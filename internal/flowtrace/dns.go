// SPDX-License-Identifier: Apache-2.0

package flowtrace

import (
	"net"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

const (
	maxDNSFrame     = 64 * 1024
	maxDNSExchanges = 8
	maxDNSAnswers   = 16
)

// DNSExchange is a request/response pair observed inside one port-53 flow.
type DNSExchange struct {
	QueryName    string
	QueryType    string
	ResponseCode string
	Answers      []DNSAnswer
	Duration     time.Duration
	Incomplete   bool
	Truncated    bool
}

// DNSAnswer is a supported DNS answer without the raw DNS message.
type DNSAnswer struct {
	Type  string
	Value string
	TTL   time.Duration
}

type dnsKey struct {
	id    uint16
	name  string
	type_ dnsmessage.Type
	class dnsmessage.Class
}

type dnsPending struct {
	started  time.Time
	exchange DNSExchange
}

type dnsFlow struct {
	tcp       bool
	uplink    []byte
	downlink  []byte
	pending   map[dnsKey]dnsPending
	order     []dnsKey
	completed []DNSExchange
	dropped   int64
}

func newDNSFlow(network string) *dnsFlow { return &dnsFlow{tcp: network == "tcp"} }

func (d *dnsFlow) observe(data []byte, uplink bool) {
	if d.tcp {
		d.observeTCP(data, uplink)
		return
	}
	if len(data) > maxDNSFrame {
		d.drop()
		return
	}
	d.observeMessage(data, uplink)
}

func (d *dnsFlow) observeTCP(data []byte, uplink bool) {
	stream := &d.downlink
	if uplink {
		stream = &d.uplink
	}
	if len(data) > maxDNSFrame+2-len(*stream) {
		d.drop()
		return
	}
	*stream = append(*stream, data...)
	for len(*stream) >= 2 {
		size := int((*stream)[0])<<8 | int((*stream)[1])
		if size == 0 || size > maxDNSFrame {
			d.drop()
			return
		}
		if len(*stream) < size+2 {
			return
		}
		d.observeMessage((*stream)[2:size+2], uplink)
		discardPrefix(stream, size+2)
	}
}

func (d *dnsFlow) observeMessage(message []byte, uplink bool) {
	var parser dnsmessage.Parser
	header, err := parser.Start(message)
	if err != nil {
		d.dropped++
		return
	}
	questions, err := parser.AllQuestions()
	if err != nil || len(questions) != 1 {
		d.dropped++
		return
	}
	question := questions[0]
	name := validDNSName(question.Name.String())
	if name == "" {
		d.dropped++
		return
	}
	key := dnsKey{id: header.ID, name: name, type_: question.Type, class: question.Class}
	if !header.Response {
		if !uplink || !d.reserve(key) {
			d.dropped++
			return
		}
		d.pending[key] = dnsPending{started: time.Now(), exchange: DNSExchange{
			QueryName:  name,
			QueryType:  strconv.FormatUint(uint64(question.Type), 10),
			Answers:    []DNSAnswer{},
			Incomplete: true,
		}}
		d.order = append(d.order, key)
		return
	}
	if uplink {
		d.dropped++
		return
	}
	pending, ok := d.pending[key]
	if !ok {
		d.dropped++
		return
	}
	answers, err := parser.AllAnswers()
	if err != nil {
		d.dropped++
		return
	}
	delete(d.pending, key)
	pending.exchange.ResponseCode = strconv.FormatUint(uint64(header.RCode), 10)
	pending.exchange.Duration = time.Since(pending.started)
	pending.exchange.Incomplete = false
	pending.exchange.Truncated = header.Truncated
	for _, answer := range answers {
		value, ok := dnsAnswer(answer)
		if !ok {
			continue
		}
		if len(pending.exchange.Answers) == maxDNSAnswers {
			d.dropped++
			break
		}
		pending.exchange.Answers = append(pending.exchange.Answers, value)
	}
	d.completed = append(d.completed, pending.exchange)
}

func (d *dnsFlow) reserve(key dnsKey) bool {
	if d.pending == nil {
		d.pending = make(map[dnsKey]dnsPending)
	}
	if previous, ok := d.pending[key]; ok {
		delete(d.pending, key)
		d.completed = append(d.completed, previous.exchange)
	}
	return len(d.pending)+len(d.completed) < maxDNSExchanges
}

func (d *dnsFlow) drop() {
	d.dropped++
	d.clearStreams()
}

func (d *dnsFlow) finish() { d.clearStreams() }

func (d *dnsFlow) clearStreams() {
	zero(d.uplink)
	zero(d.downlink)
	d.uplink, d.downlink = nil, nil
}

func (d *dnsFlow) snapshot() ([]DNSExchange, int64) {
	if len(d.completed) == 0 && len(d.pending) == 0 {
		return nil, d.dropped
	}
	result := make([]DNSExchange, 0, len(d.completed)+len(d.pending))
	result = append(result, d.completed...)
	for _, key := range d.order {
		if pending, ok := d.pending[key]; ok {
			result = append(result, pending.exchange)
		}
	}
	for i := range result {
		result[i].Answers = append([]DNSAnswer(nil), result[i].Answers...)
	}
	return result, d.dropped
}

func discardPrefix(value *[]byte, count int) {
	remainder := copy(*value, (*value)[count:])
	zero((*value)[remainder:])
	*value = (*value)[:remainder]
}

func zero(value []byte) {
	for i := range value {
		value[i] = 0
	}
}

func validDNSName(value string) string {
	value = strings.TrimSuffix(value, ".")
	if len(value) == 0 || len(value) > 253 {
		return ""
	}
	for _, label := range strings.Split(value, ".") {
		if len(label) == 0 || len(label) > 63 {
			return ""
		}
		for _, character := range label {
			if character >= 'a' && character <= 'z' || character >= 'A' && character <= 'Z' || character >= '0' && character <= '9' || character == '-' || character == '_' {
				continue
			}
			return ""
		}
	}
	return value
}

func dnsAnswer(answer dnsmessage.Resource) (DNSAnswer, bool) {
	ttl := time.Duration(answer.Header.TTL) * time.Second
	switch body := answer.Body.(type) {
	case *dnsmessage.AResource:
		return DNSAnswer{Type: "a", Value: net.IP(body.A[:]).String(), TTL: ttl}, true
	case *dnsmessage.AAAAResource:
		return DNSAnswer{Type: "aaaa", Value: net.IP(body.AAAA[:]).String(), TTL: ttl}, true
	case *dnsmessage.CNAMEResource:
		if value := validDNSName(body.CNAME.String()); value != "" {
			return DNSAnswer{Type: "cname", Value: value, TTL: ttl}, true
		}
	}
	return DNSAnswer{}, false
}
