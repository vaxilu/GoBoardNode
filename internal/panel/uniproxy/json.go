package uniproxy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
)

// Int 接受数字和内容为数字的字符串，空字符串为 0。面板的部分设置按填写的原样保存，类型不固定。
type Int int

func (i *Int) UnmarshalJSON(data []byte) error {
	text := strings.TrimSpace(strings.Trim(string(data), `"`))
	if text == "" || text == "null" {
		*i = 0
		return nil
	}
	f, err := strconv.ParseFloat(text, 64)
	if err != nil {
		return fmt.Errorf("%s 不是数字", data)
	}
	*i = Int(f)
	return nil
}

// Bool 接受 true、1 以及相同内容的字符串，其他都为 false。
type Bool bool

func (b *Bool) UnmarshalJSON(data []byte) error {
	text := strings.Trim(string(data), `"`)
	*b = text == "true" || text == "1"
	return nil
}

// Object 是 JSON 对象。PHP 把没有内容的关联数组编码为 []，此时 Value 为零值。
type Object[T any] struct{ Value T }

func (o *Object[T]) UnmarshalJSON(data []byte) error {
	if isEmpty(data) {
		return nil
	}
	return json.Unmarshal(data, &o.Value)
}

func isEmpty(data []byte) bool {
	switch string(bytes.TrimSpace(data)) {
	case "", "null", "[]", "{}", `""`:
		return true
	default:
		return false
	}
}

// StringList 接受数组、单个值和以逗号分隔的字符串。
type StringList []string

func (l *StringList) UnmarshalJSON(data []byte) error {
	*l = nil
	if isEmpty(data) {
		return nil
	}
	var items []any
	if json.Unmarshal(data, &items) != nil {
		var item any
		if err := json.Unmarshal(data, &item); err != nil {
			return err
		}
		for part := range strings.SplitSeq(fmt.Sprint(item), ",") {
			items = append(items, part)
		}
	}
	for _, item := range items {
		if text := strings.TrimSpace(fmt.Sprint(item)); text != "" {
			*l = append(*l, text)
		}
	}
	return nil
}
