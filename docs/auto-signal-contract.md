# AUTO 2.1: срочный сигнал SDK (локальный исходный контракт)

Это сравнение относится к исходникам SDK после изменения 2.1, а не к уже выпущенному бинарному артефакту. `RUNNING` и адресный ответ SDK не доказывают работу системного TUN: приложение самостоятельно проверяет две контрольные цели через текущую VPN Network и принимает только HTTP 204.

| Граница | SDK 0.1.1 (`b94307f`) | После 2.1 |
|---|---|---|
| Владелец выбора | `StartAuto` запускает один фоновый `autoLoop`; входа от хоста нет | Тот же `StartAuto`/`autoLoop`, `SignalAuto(epoch, remainingMs)` будит его немедленно; отдельного координатора выбора нет. |
| Срок | 30 с после выбора, 5 с после пустого прохода; активный тег до двух раз по 3 с, остальные последовательно в отдельном 12-секундном окне | Плановые интервалы сохраняются. Срочный сигнал начинает **свой** монотонный срок при входе: `min(6 с, remainingMs − 14 с)`, где 12 с оставлены двум последовательным HEAD хоста и 2 с — возможному безопасному старту резерва. При меньшем остатке проход не начинается. Уже начатый плановый проход отменяется внутри общего срока сигнала, не получает дополнительных 12 с. |
| Наложение проходов | Хост ждёт окончания старого прохода/таймера | Сигнал повышает поколение, отменяет контекст старого прохода и запускает срочный проход только после возврата его `Probe`. Если тот не вернулся до срока, результат `interrupted_not_rechecked`; второй цикл и конкурентная проба не запускаются, старый ответ не пишет выбор. |
| Выбор и результат | Выбор наблюдается в `State.selectedOutbound`; пустой поиск возвращает `NO_AVAILABLE_CANDIDATE`, старый pin остаётся | `AutoResult` даёт `outcome`, `selectedOutbound`, `networkEpoch`, `engineGeneration`, `selectionGeneration`, `pinReleased`. Исходы: `selected`, `exhausted`, `timeout_with_untried`, `interrupted_not_rechecked`, `unmanaged`, `cancel`, `BUSY`. `exhausted` возможен только после завершения проверенных кандидатов; срок и вытеснение не являются отказом. На завершённом пустом проходе старый pin снимается с подтверждением либо останавливается сеанс при ошибке selector. При прерывании может остаться неподтверждённый старый pin (`pinReleased=false`): не считать его восстановлением и не продолжать использовать без системной проверки/остановки. |
| Стоп и lease | `StopAuto` обнуляет `s.auto` до попытки снять pin; ошибка оставляет исход неопределённым | `StopAuto` снимает установленный pin до освобождения владельца. Ошибка selector возвращает `STOP_UNCONFIRMED`, запускает остановку сеанса; новый native runtime не допускается, пока `Runtime.Close` не подтвердит освобождение. `StopAutoForSelection(epoch, engineGeneration, selectionGeneration)` отвергает позднюю остановку старого прохода/сеанса. Безусловный `StopAuto` оставлен для прежних клиентов. |
| Ручная проба / явный override | `NewProbe` имеет отдельный ручной слот; явный override несовместим со `StartAuto` | Ручной `NewProbe` по-прежнему не пишет AUTO-pin; при явном override `SignalAuto` сообщает `BUSY`. Общий предел проб и объединение совпадающих запросов пока не введены. |
| Первичный запуск / ранняя потеря TUN | SDK знает `running`, epoch и работу движка, не знает историю системного 204 или бюджет потерь TUN | Срочный сигнал принимается только на работающем поколении и совпавшей сетевой эпохе; первичный `RUNNING` не превращается в «подключено». Ранний `Reestablish`/`Exhausted` и первичный Connect остаются разными решениями хоста: SDK не выбирает целый резерв и не проверяет закрытый TUN. |

Пример для следующей интеграции (только после выбора доказанной управляемой группы):

```go
if err := session.StartAuto("balance", "https://probe.example.invalid/204", 204); err != nil {
    // BUSY/CONFIG_INVALID/UNSUPPORTED — не считать группа восстановленной.
}
// После двух неудачных пар HEAD на том же Network хост открывает R.
// remainingMs вычисляется из одного time.Time дедлайна через time.Until,
// а не заново от technical command ID.
result, err := session.SignalAuto(networkEpoch, int(time.Until(recoveryDeadline).Milliseconds()))
if err == nil && result.Outcome == "selected" {
    // Проверить новый поток через result.SelectedOutbound без direct,
    // затем оба системных HEAD через актуальный TUN; только 204 подтверждает C.
}
// Только в callback отменяемого прежнего прохода (oldResult — сохранённый результат):
if oldResult != nil {
    _ = session.StopAutoForSelection(oldResult.NetworkEpoch, oldResult.EngineGeneration, oldResult.SelectionGeneration)
}
```

Привязки вызывают тот же контракт (остаток от монотонного срока вычисляет хост):

```kotlin
val selection = session.signalAuto(networkEpoch, remainingMs)
// Старый обработчик: session.stopAutoForSelection(old.networkEpoch, old.engineGeneration, old.selectionGeneration)
```

```swift
let selection = try session.signalAuto(epoch: networkEpoch, remainingMs: remainingMs)
// Старый обработчик: try session.stopAutoForSelection(epoch: old.networkEpoch, generation: old.engineGeneration, selectionGeneration: old.selectionGeneration)
```

Вызов блокирующий, поэтому не выполнять его на главном потоке или очереди жизненного цикла, которая обязана обрабатывать отмену. На смене Network/DNS/адресов хост повышает epoch через `UpdateNetwork`; одни метаданные или сон на том же пути epoch не меняют. Неподтверждённая остановка требует `Stop`/ожидания подтверждения, а не нового `Start` поверх lease.

Исторический срез 2.1: этот документ описывает промежуточный контракт. Реализация ограниченных волн, точного 204, общей пробы и платформенных привязок описана в [актуальном контракте 2.3](auto-waves-contract.md). До публикации совместимых бинарников и проверки текущего TUN не устанавливать SDK вместо принятой пары приложения и SDK.
