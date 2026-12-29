package base91

import (
	"bytes"
	"errors"
	"io"
	"testing"
	"testing/iotest"

	"github.com/dromara/dongle/internal/mock"
	"github.com/stretchr/testify/assert"
)

// TestStdEncoder_Encode tests standard base91 encoding scenarios.
func TestStdEncoder_Encode(t *testing.T) {
	t.Run("encode empty input", func(t *testing.T) {
		encoder := NewStdEncoder()
		result := encoder.Encode([]byte{})
		assert.Nil(t, result)
		assert.Nil(t, encoder.Error)
	})

	t.Run("encode simple string", func(t *testing.T) {
		encoder := NewStdEncoder()
		original := []byte("hello world")
		encoded := encoder.Encode(original)
		assert.Equal(t, []byte("TPwJh>Io2Tv!lE"), encoded)
		assert.Nil(t, encoder.Error)
	})

	t.Run("encode with different byte counts", func(t *testing.T) {
		encoder := NewStdEncoder()

		// Test single byte
		encoded := encoder.Encode([]byte{42})
		assert.Equal(t, []byte("qA"), encoded)
		assert.Nil(t, encoder.Error)

		// Test two bytes
		encoded = encoder.Encode([]byte{42, 43})
		assert.Equal(t, []byte("lfB"), encoded)
		assert.Nil(t, encoder.Error)

		// Test three bytes
		encoded = encoder.Encode([]byte{42, 43, 44})
		assert.Equal(t, []byte("lf@D"), encoded)
		assert.Nil(t, encoder.Error)

		// Test four bytes
		encoded = encoder.Encode([]byte{42, 43, 44, 45})
		assert.Equal(t, []byte("lfjaL"), encoded)
		assert.Nil(t, encoder.Error)

		// Test five bytes
		encoded = encoder.Encode([]byte{42, 43, 44, 45, 46})
		assert.Equal(t, []byte("lfjargA"), encoded)
		assert.Nil(t, encoder.Error)
	})

	t.Run("encode all zeros", func(t *testing.T) {
		encoder := NewStdEncoder()
		original := []byte{0x00, 0x01, 0x02, 0x03}
		encoded := encoder.Encode(original)
		assert.Equal(t, []byte(":C#(A"), encoded)
		assert.Nil(t, encoder.Error)
	})

	t.Run("encode unicode string", func(t *testing.T) {
		encoder := NewStdEncoder()
		original := []byte("你好世界")
		encoded := encoder.Encode(original)
		assert.Equal(t, []byte("I_5k7a9aug!32zR"), encoded)
		assert.Nil(t, encoder.Error)
	})

	t.Run("encode binary data", func(t *testing.T) {
		encoder := NewStdEncoder()
		original := []byte{0xFF, 0xFE, 0xFD, 0xFC, 0xFB, 0xFA}
		encoded := encoder.Encode(original)
		assert.Equal(t, []byte("S|dWS|uF"), encoded)
		assert.Nil(t, encoder.Error)
	})

	t.Run("encode large data", func(t *testing.T) {
		encoder := NewStdEncoder()
		original := bytes.Repeat([]byte("Hello, World! "), 100)
		encoded := encoder.Encode(original)
		assert.Equal(t, []byte(">OwJh>}AQ;r@@Y?F"), encoded[:16])
		assert.Nil(t, encoder.Error)
	})

	t.Run("encode with leading zeros", func(t *testing.T) {
		encoder := NewStdEncoder()
		input := []byte{0x00, 0x00, 0x01, 0x02, 0x03}
		result := encoder.Encode(input)
		assert.Equal(t, []byte("AAyWFB"), result)
		assert.Nil(t, encoder.Error)
	})
}

func TestStdEncoderDecoder_ErrorShortCircuit(t *testing.T) {
	t.Run("encoder preset error", func(t *testing.T) {
		enc := NewStdEncoder()
		enc.Error = assert.AnError
		out := enc.Encode([]byte("hello"))
		assert.Nil(t, out)
	})

	t.Run("decoder preset error", func(t *testing.T) {
		dec := NewStdDecoder()
		dec.Error = assert.AnError
		out, err := dec.Decode([]byte("TPwJh>A"))
		assert.Nil(t, out)
		assert.Equal(t, assert.AnError, err)
	})
}

// TestStdDecoder_Decode tests standard base91 decoding scenarios.
func TestStdDecoder_Decode(t *testing.T) {
	t.Run("decode empty input", func(t *testing.T) {
		decoder := NewStdDecoder()
		result, err := decoder.Decode([]byte{})
		assert.Nil(t, result)
		assert.Nil(t, err)
	})

	t.Run("decode simple string", func(t *testing.T) {
		decoder := NewStdDecoder()
		encoded := []byte("TPwJh>Io2Tv!lE")
		decoded, err := decoder.Decode(encoded)
		assert.Nil(t, err)
		assert.Equal(t, []byte("hello world"), decoded)
	})

	t.Run("decode with different byte counts", func(t *testing.T) {
		decoder := NewStdDecoder()

		// Test single byte
		decoded, err := decoder.Decode([]byte("qA"))
		assert.Nil(t, err)
		assert.Equal(t, []byte{42}, decoded)

		// Test two bytes
		decoded, err = decoder.Decode([]byte("lfB"))
		assert.Nil(t, err)
		assert.Equal(t, []byte{42, 43}, decoded)

		// Test three bytes
		decoded, err = decoder.Decode([]byte("lf@D"))
		assert.Nil(t, err)
		assert.Equal(t, []byte{42, 43, 44}, decoded)

		// Test four bytes
		decoded, err = decoder.Decode([]byte("lfjaL"))
		assert.Nil(t, err)
		assert.Equal(t, []byte{42, 43, 44, 45}, decoded)

		// Test five bytes
		decoded, err = decoder.Decode([]byte("lfjargA"))
		assert.Nil(t, err)
		assert.Equal(t, []byte{42, 43, 44, 45, 46}, decoded)
	})

	t.Run("decode all zeros", func(t *testing.T) {
		decoder := NewStdDecoder()
		encoded := []byte(":C#(A")
		decoded, err := decoder.Decode(encoded)
		assert.Nil(t, err)
		assert.Equal(t, []byte{0x00, 0x01, 0x02, 0x03}, decoded)
	})

	t.Run("decode unicode string", func(t *testing.T) {
		decoder := NewStdDecoder()
		encoded := []byte("I_5k7a9aug!32zR")
		decoded, err := decoder.Decode(encoded)
		assert.Nil(t, err)
		assert.Equal(t, []byte("你好世界"), decoded)
	})

	t.Run("decode binary data", func(t *testing.T) {
		decoder := NewStdDecoder()
		encoded := []byte("S|dWS|uF")
		decoded, err := decoder.Decode(encoded)
		assert.Nil(t, err)
		assert.Equal(t, []byte{0xFF, 0xFE, 0xFD, 0xFC, 0xFB, 0xFA}, decoded)
	})

	t.Run("decode with leading zeros", func(t *testing.T) {
		decoder := NewStdDecoder()
		encoded := []byte("AAyWFB")
		decoded, err := decoder.Decode(encoded)
		assert.Nil(t, err)
		assert.Equal(t, []byte{0x00, 0x00, 0x01, 0x02, 0x03}, decoded)
	})

	// Cover leftover single-character path (v != -1 at end)
	t.Run("decode leftover single char", func(t *testing.T) {
		dec := NewStdDecoder()
		// One valid base91 character; will leave v != -1 and flush one byte
		out, err := dec.Decode([]byte("A"))
		assert.NoError(t, err)
		assert.Equal(t, 1, len(out))
	})
}

// TestStreamEncoder_Write tests writing to the stream encoder.
func TestStreamEncoder_Write(t *testing.T) {
	t.Run("write data", func(t *testing.T) {
		file := mock.NewFile(nil, "test.txt")
		defer file.Close()
		encoder := NewStreamEncoder(file).(*StreamEncoder)

		data := []byte("hello")
		n, err := encoder.Write(data)

		assert.Equal(t, 5, n)
		assert.Nil(t, err)
		// With true streaming, data is processed immediately and state is maintained in queue/numBits
		assert.Greater(t, encoder.numBits, uint(0)) // Should have some bits in queue after writing
	})

	t.Run("write multiple times", func(t *testing.T) {
		file := mock.NewFile(nil, "test.txt")
		defer file.Close()
		encoder := NewStreamEncoder(file).(*StreamEncoder)

		data1 := []byte("hello")
		data2 := []byte(" world")

		n1, err1 := encoder.Write(data1)
		n2, err2 := encoder.Write(data2)

		assert.Equal(t, 5, n1)
		assert.Nil(t, err1)
		assert.Equal(t, 6, n2)
		assert.Nil(t, err2)
		// With true streaming, data is processed immediately and state is maintained
		assert.Greater(t, len(file.Bytes()), 0) // Should have encoded output
	})

	t.Run("write with existing error", func(t *testing.T) {
		encoder := &StreamEncoder{Error: errors.New("test error")}
		data := []byte("hello")
		n, err := encoder.Write(data)
		assert.Equal(t, 0, n)
		assert.Error(t, err)
		assert.Equal(t, "test error", err.Error())
	})

	t.Run("write empty data", func(t *testing.T) {
		file := mock.NewFile(nil, "test.txt")
		defer file.Close()
		encoder := NewStreamEncoder(file).(*StreamEncoder)
		var data []byte
		n, err := encoder.Write(data)
		assert.Equal(t, 0, n)
		assert.Nil(t, err)
		assert.Equal(t, uint(0), encoder.numBits) // Should have no bits in queue
	})

	t.Run("write with writer error", func(t *testing.T) {
		errorWriter := mock.NewErrorWriteCloser(errors.New("write error"))
		encoder := NewStreamEncoder(errorWriter).(*StreamEncoder)

		data := make([]byte, 13) // Exactly 13 bytes to trigger chunk processing
		for i := range data {
			data[i] = byte(i)
		}

		n, err := encoder.Write(data)
		assert.Equal(t, 13, n)
		assert.Error(t, err)
		assert.Equal(t, "write error", err.Error())
	})

	t.Run("write with exact chunk size", func(t *testing.T) {
		file := mock.NewFile(nil, "test.txt")
		defer file.Close()
		encoder := NewStreamEncoder(file).(*StreamEncoder)

		data := make([]byte, 13) // Exactly 13 bytes
		for i := range data {
			data[i] = byte(i)
		}

		n, err := encoder.Write(data)
		assert.Equal(t, 13, n)
		assert.Nil(t, err)
	})

	t.Run("write with multiple chunks", func(t *testing.T) {
		file := mock.NewFile(nil, "test.txt")
		defer file.Close()
		encoder := NewStreamEncoder(file).(*StreamEncoder)

		data := make([]byte, 26) // Exactly 2 chunks of 13 bytes
		for i := range data {
			data[i] = byte(i)
		}

		n, err := encoder.Write(data)
		assert.Equal(t, 26, n)
		assert.Nil(t, err)
	})

	t.Run("write with remainder", func(t *testing.T) {
		file := mock.NewFile(nil, "test.txt")
		defer file.Close()
		encoder := NewStreamEncoder(file).(*StreamEncoder)

		data := make([]byte, 20) // 13 + 7 bytes, will have 7 bytes remainder
		for i := range data {
			data[i] = byte(i)
		}

		n, err := encoder.Write(data)
		assert.Equal(t, 20, n)
		assert.Nil(t, err)
	})
}

// TestStreamEncoder_Close tests closing the stream encoder.
func TestStreamEncoder_Close(t *testing.T) {
	t.Run("close with data", func(t *testing.T) {
		file := mock.NewFile(nil, "test.txt")
		defer file.Close()
		encoder := NewStreamEncoder(file).(*StreamEncoder)

		// Write some data
		encoder.Write([]byte("hello"))

		// Close should encode and write the data
		err := encoder.Close()
		assert.Nil(t, err)

		// Check that data was encoded and written
		expected := "TPwJh>A" // "hello" encoded with base91
		assert.Equal(t, expected, string(file.Bytes()))
	})

	t.Run("close without data", func(t *testing.T) {
		file := mock.NewFile(nil, "test.txt")
		defer file.Close()
		encoder := NewStreamEncoder(file).(*StreamEncoder)

		err := encoder.Close()
		assert.Nil(t, err)
		assert.Empty(t, string(file.Bytes()))
	})

	t.Run("close with existing error", func(t *testing.T) {
		encoder := &StreamEncoder{Error: errors.New("test error")}
		err := encoder.Close()
		assert.Error(t, err)
		assert.Equal(t, "test error", err.Error())
	})

	t.Run("close with write error", func(t *testing.T) {
		errorWriter := mock.NewErrorWriteCloser(errors.New("write error"))
		encoder := NewStreamEncoder(errorWriter).(*StreamEncoder)
		encoder.Write([]byte("hello"))
		err := encoder.Close()
		assert.Error(t, err)
		assert.Equal(t, "write error", err.Error())
	})
}

// chunkReader returns its steps one by one, each with its data and error.
type chunkReader struct {
	steps []chunkStep
}

type chunkStep struct {
	data string
	err  error
}

func (r *chunkReader) Read(p []byte) (int, error) {
	if len(r.steps) == 0 {
		return 0, io.EOF
	}
	step := r.steps[0]
	r.steps = r.steps[1:]
	return copy(p, step.data), step.err
}

// TestStreamDecoder_Incremental tests decoding across chunk boundaries.
func TestStreamDecoder_Incremental(t *testing.T) {
	large := make([]byte, 5001)
	for i := range large {
		large[i] = byte(i * i >> 3)
	}

	t.Run("larger than the read buffer", func(t *testing.T) {
		for size := 800; size <= len(large); size += 97 {
			encoded := NewStdEncoder().Encode(large[:size])
			decoded, err := io.ReadAll(NewStreamDecoder(bytes.NewReader(encoded)))
			assert.Nil(t, err)
			assert.Equal(t, large[:size], decoded)
		}
	})

	t.Run("every chunk boundary", func(t *testing.T) {
		for size := 1; size <= 24; size++ {
			encoded := string(NewStdEncoder().Encode(large[100 : 100+size]))
			for i := 0; i <= len(encoded); i++ {
				for j := i; j <= len(encoded); j++ {
					r := &chunkReader{steps: []chunkStep{
						{data: encoded[:i]}, {data: encoded[i:j]}, {data: encoded[j:]},
					}}
					decoded, err := io.ReadAll(NewStreamDecoder(r))
					assert.Nil(t, err)
					assert.Equal(t, large[100:100+size], decoded)
				}
			}
		}
	})

	t.Run("iotest readers", func(t *testing.T) {
		encoded := NewStdEncoder().Encode(large)
		readers := map[string]func(io.Reader) io.Reader{
			"one byte": iotest.OneByteReader,
			"half":     iotest.HalfReader,
			"data err": iotest.DataErrReader,
		}
		for name, wrap := range readers {
			t.Run(name, func(t *testing.T) {
				decoded, err := io.ReadAll(NewStreamDecoder(wrap(bytes.NewReader(encoded))))
				assert.Nil(t, err)
				assert.Equal(t, large, decoded)
			})
		}
		assert.Nil(t, iotest.TestReader(NewStreamDecoder(bytes.NewReader(encoded)), large))
	})

	t.Run("pipe that remains open", func(t *testing.T) {
		encoded := NewStdEncoder().Encode([]byte("hello"))
		pr, pw := io.Pipe()
		defer pr.Close()
		decoder := NewStreamDecoder(pr)

		go func() {
			// Write a complete pair plus one character of the next one
			// and keep the pipe open.
			_, _ = pw.Write(encoded[:3])
		}()

		buf := make([]byte, 10)
		n, err := decoder.Read(buf)
		assert.Nil(t, err)
		assert.Equal(t, []byte("h"), buf[:n])

		go func() {
			_, _ = pw.Write(encoded[3:])
			_ = pw.Close()
		}()

		rest, err := io.ReadAll(decoder)
		assert.Nil(t, err)
		assert.Equal(t, []byte("ello"), rest)
	})

	t.Run("invalid character position in a later chunk", func(t *testing.T) {
		encoded := string(NewStdEncoder().Encode([]byte("hello")))
		r := &chunkReader{steps: []chunkStep{{data: encoded[:3]}, {data: encoded[3:4] + "-"}}}
		decoder := NewStreamDecoder(r)
		decoded, err := io.ReadAll(decoder)
		assert.Equal(t, []byte("h"), decoded)
		assert.Equal(t, CorruptInputError(4), err)
		// The error is sticky
		_, err = decoder.Read(make([]byte, 1))
		assert.Equal(t, CorruptInputError(4), err)
	})

	t.Run("error partway through reading", func(t *testing.T) {
		encoded := string(NewStdEncoder().Encode([]byte("hello")))
		r := &chunkReader{steps: []chunkStep{
			{data: encoded[:1], err: assert.AnError},
			{data: encoded[1:3], err: assert.AnError},
			{data: encoded[3:]},
		}}
		decoder := NewStreamDecoder(r)
		buf := make([]byte, 10)

		// Only an incomplete pair has been read
		n, err := decoder.Read(buf)
		assert.Equal(t, 0, n)
		assert.Equal(t, assert.AnError, err)

		// Data read together with the error is returned first
		n, err = decoder.Read(buf)
		assert.Nil(t, err)
		assert.Equal(t, []byte("h"), buf[:n])
		n, err = decoder.Read(buf)
		assert.Equal(t, 0, n)
		assert.Equal(t, assert.AnError, err)

		// Retrying continues without losing any input
		rest, err := io.ReadAll(decoder)
		assert.Nil(t, err)
		assert.Equal(t, []byte("ello"), rest)
	})
}

// TestStreamDecoder_Read tests reading from the stream decoder.
func TestStreamDecoder_Read(t *testing.T) {
	t.Run("read from buffer", func(t *testing.T) {
		decoder := &StreamDecoder{
			buffer: []byte("hello"),
			pos:    0,
		}

		buf := make([]byte, 3)
		n, err := decoder.Read(buf)

		assert.Equal(t, 3, n)
		assert.Nil(t, err)
		assert.Equal(t, []byte("hel"), buf)
		assert.Equal(t, 3, decoder.pos)
	})

	t.Run("read from reader", func(t *testing.T) {
		// Create encoded data
		encoded := "TPwJh>A" // "hello" encoded
		file := mock.NewFile([]byte(encoded), "test.txt")
		defer file.Close()
		decoder := NewStreamDecoder(file).(*StreamDecoder)

		// The last byte is only known at EOF, so it may need a second Read
		buf := make([]byte, 5)
		n, err := io.ReadFull(decoder, buf)

		assert.Equal(t, 5, n)
		assert.Nil(t, err)
		assert.Equal(t, []byte("hello"), buf[:n])
	})

	t.Run("read with partial buffer", func(t *testing.T) {
		encoded := "TPwJh>A"
		file := mock.NewFile([]byte(encoded), "test.txt")
		defer file.Close()
		decoder := NewStreamDecoder(file).(*StreamDecoder)

		buf := make([]byte, 3)
		n, err := decoder.Read(buf)

		assert.Equal(t, 3, n)
		assert.Nil(t, err)
		assert.Equal(t, []byte("hel"), buf)

		// Read remaining data
		n2, err2 := io.ReadFull(decoder, buf[:2])
		assert.Equal(t, 2, n2)
		assert.Nil(t, err2)
		assert.Equal(t, []byte("lo"), buf[:n2])
	})

	t.Run("read from empty reader", func(t *testing.T) {
		file := mock.NewFile([]byte{}, "test.txt")
		defer file.Close()
		decoder := NewStreamDecoder(file).(*StreamDecoder)

		buf := make([]byte, 10)
		n, err := decoder.Read(buf)

		assert.Equal(t, 0, n)
		assert.Equal(t, io.EOF, err)
	})

	t.Run("read with existing error", func(t *testing.T) {
		decoder := &StreamDecoder{Error: errors.New("test error")}
		buf := make([]byte, 10)
		n, err := decoder.Read(buf)
		assert.Equal(t, 0, n)
		assert.Error(t, err)
		assert.Equal(t, "test error", err.Error())
	})

	t.Run("read with no complete groups", func(t *testing.T) {
		file := mock.NewFile([]byte("AB"), "test.txt")
		defer file.Close()
		decoder := NewStreamDecoder(file).(*StreamDecoder)
		buf := make([]byte, 10)
		n, err := decoder.Read(buf)
		assert.Equal(t, 1, n) // base91 decoder processes what it can
		assert.Nil(t, err)
	})

	t.Run("read with EOF and no data", func(t *testing.T) {
		file := mock.NewFile([]byte{}, "test.txt")
		defer file.Close()
		decoder := NewStreamDecoder(file).(*StreamDecoder)

		buf := make([]byte, 10)
		n, err := decoder.Read(buf)
		assert.Equal(t, io.EOF, err)
		assert.Equal(t, 0, n)
	})

	t.Run("read with EOF and remaining data", func(t *testing.T) {
		file := mock.NewFile([]byte("TPwJh>Io2Tv!lE"), "test.txt")
		defer file.Close()
		decoder := NewStreamDecoder(file).(*StreamDecoder)

		buf := make([]byte, 10)
		n, err := decoder.Read(buf)
		assert.Equal(t, 10, n) // Buffer size limits the read
		assert.Nil(t, err)
	})

	t.Run("read with buffer position at end", func(t *testing.T) {
		file := mock.NewFile([]byte("TPwJh>Io2Tv!lE"), "test.txt")
		defer file.Close()
		decoder := NewStreamDecoder(file).(*StreamDecoder)
		decoder.buffer = []byte("hello world")
		decoder.pos = 11 // At the end of buffer

		buf := make([]byte, 10)
		n, err := decoder.Read(buf)
		assert.Equal(t, 10, n) // Actually reads from reader since buffer is empty
		assert.Nil(t, err)
	})
}

// TestStdError tests standard base91 error scenarios.
func TestStdError(t *testing.T) {
	t.Run("decode invalid character", func(t *testing.T) {
		decoder := NewStdDecoder()
		result, err := decoder.Decode([]byte("ABC DEF"))
		assert.Nil(t, result)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "base91: illegal data at input byte")
	})

	t.Run("encoder invalid alphabet", func(t *testing.T) {
		encoder := &StdEncoder{alphabet: "invalid"}
		result := encoder.Encode([]byte("hello"))
		assert.NotNil(t, result) // base91 encoder doesn't validate alphabet length
		assert.Nil(t, encoder.Error)
	})

	t.Run("decoder invalid alphabet", func(t *testing.T) {
		decoder := &StdDecoder{alphabet: "invalid"}
		result, err := decoder.Decode([]byte("ABC"))
		assert.NotNil(t, result) // base91 decoder doesn't validate alphabet length
		assert.Nil(t, err)
	})

	t.Run("corrupt input error message", func(t *testing.T) {
		err := CorruptInputError(5)
		expected := "coding/base91: illegal data at input byte 5"
		assert.Equal(t, expected, err.Error())
	})

	t.Run("alphabet size error message", func(t *testing.T) {
		err := AlphabetSizeError(50)
		expected := "coding/base91: invalid alphabet, the alphabet length must be 91, got 50"
		assert.Equal(t, expected, err.Error())
	})
}

// TestStreamError tests stream base91 error scenarios.
func TestStreamError(t *testing.T) {
	t.Run("stream encoder close with writer error", func(t *testing.T) {
		errorWriter := mock.NewErrorWriteCloser(errors.New("write error"))
		encoder := NewStreamEncoder(errorWriter).(*StreamEncoder)

		encoder.Write([]byte("hello"))
		err := encoder.Close()
		assert.Error(t, err)
		assert.Equal(t, "write error", err.Error())
	})

	t.Run("stream decoder with reader error", func(t *testing.T) {
		errorReader := mock.NewErrorFile(errors.New("read error"))
		decoder := NewStreamDecoder(errorReader).(*StreamDecoder)

		buf := make([]byte, 10)
		n, err := decoder.Read(buf)
		assert.Equal(t, 0, n)
		assert.Error(t, err)
		assert.Equal(t, "read error", err.Error())
	})

	t.Run("stream decoder with decode error", func(t *testing.T) {
		file := mock.NewFile([]byte("ABC DEF"), "test.txt")
		defer file.Close()
		decoder := NewStreamDecoder(file).(*StreamDecoder)

		buf := make([]byte, 10)
		n, err := decoder.Read(buf)
		assert.Equal(t, 0, n)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "base91: illegal data at input byte")
	})

	t.Run("stream decoder with mock error reader", func(t *testing.T) {
		errorReader := mock.NewErrorFile(errors.New("mock error"))
		decoder := NewStreamDecoder(errorReader).(*StreamDecoder)

		buf := make([]byte, 10)
		n, err := decoder.Read(buf)
		assert.Equal(t, 0, n)
		assert.Error(t, err)
		assert.Equal(t, "mock error", err.Error())
	})

	t.Run("read with invalid data", func(t *testing.T) {
		file := mock.NewFile([]byte("invalid@"), "test.txt")
		defer file.Close()
		decoder := NewStreamDecoder(file).(*StreamDecoder)

		buf := make([]byte, 10)
		n, err := decoder.Read(buf)
		assert.Equal(t, 6, n) // base91 decoder processes valid characters
		assert.Nil(t, err)
	})

	t.Run("stream encoder write with v <= 88 path", func(t *testing.T) {
		// Test the else branch in Write where v <= 88 (takes 14 bits)
		file := mock.NewFile(nil, "test.txt")
		defer file.Close()
		encoder := NewStreamEncoder(file).(*StreamEncoder)

		// Use specific bytes that will trigger v <= 88 condition
		// When v & 8191 <= 88, it takes 14 bits instead of 13
		data := []byte{0x00, 0x00, 0x00} // Low values that trigger this path
		n, err := encoder.Write(data)
		assert.Equal(t, 3, n)
		assert.Nil(t, err)
		encoder.Close()
	})

	t.Run("stream encoder close with numBits > 7 or queue > 90", func(t *testing.T) {
		// Test the close path where numBits > 7 || queue > 90
		file := mock.NewFile(nil, "test.txt")
		defer file.Close()
		encoder := NewStreamEncoder(file).(*StreamEncoder)

		// Write data that leaves significant bits in queue
		data := []byte{0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF}
		encoder.Write(data)

		err := encoder.Close()
		assert.Nil(t, err)
		assert.NotEmpty(t, string(file.Bytes()))
	})

	t.Run("stream decoder decode with remaining odd character", func(t *testing.T) {
		// Test the decode path where v != -1 at the end (odd number of characters)
		file := mock.NewFile([]byte("A"), "test.txt") // Single character
		defer file.Close()
		decoder := NewStreamDecoder(file).(*StreamDecoder)

		buf := make([]byte, 10)
		n, err := decoder.Read(buf)
		assert.True(t, n >= 0) // Should handle the remaining character
		assert.Nil(t, err)
	})

	t.Run("stream decoder decode internal empty input", func(t *testing.T) {
		// Test the internal decode function with empty input
		file := mock.NewFile([]byte("TPwJh>A"), "test.txt")
		defer file.Close()
		decoder := NewStreamDecoder(file).(*StreamDecoder)

		err := decoder.decode([]byte{})
		assert.Nil(t, err)
		assert.Empty(t, decoder.buffer)
	})

	t.Run("stream decoder decode with v <= 88 path", func(t *testing.T) {
		// Test the decode path where (v & 8191) <= 88 (takes 14 bits)
		// This happens with certain encoded data patterns
		file := mock.NewFile([]byte("AA"), "test.txt") // "AA" produces low values
		defer file.Close()
		decoder := NewStreamDecoder(file).(*StreamDecoder)

		buf := make([]byte, 10)
		n, err := decoder.Read(buf)
		assert.True(t, n >= 0)
		assert.Nil(t, err)
	})

	t.Run("stream encoder close with second write error", func(t *testing.T) {
		// Test the close path where the second Write call in Close fails
		// This happens when numBits > 7 or queue > 90 after the first Close write

		// Single byte write doesn't trigger any writes in Write(), so Close() will do 2 writes
		// We allow the first write to succeed, but the second write should fail
		errorWriter := mock.NewErrorWriteAfterN(1, errors.New("second write error"))
		encoder := NewStreamEncoder(errorWriter).(*StreamEncoder)

		// Write data that leaves bits in the queue
		// Single byte won't trigger any writes during Write(), all happens in Close()
		data := []byte{0xFF} // Single byte will leave bits in queue
		n, err := encoder.Write(data)
		assert.Equal(t, 1, n)
		assert.NoError(t, err)

		// Close() will try to write 2 times: first succeeds, second fails
		err = encoder.Close()
		assert.Error(t, err)
		assert.Equal(t, "second write error", err.Error())
		assert.Equal(t, 2, errorWriter.WriteCount()) // Verify 2 writes were attempted
	})
}
