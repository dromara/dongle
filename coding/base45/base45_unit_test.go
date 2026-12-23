package base45

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/dromara/dongle/internal/mock"
	"github.com/stretchr/testify/assert"
)

func TestStdEncoder_Encode(t *testing.T) {
	t.Run("encode empty input", func(t *testing.T) {
		encoder := NewStdEncoder()
		result := encoder.Encode([]byte{})
		assert.Nil(t, result)
		assert.Nil(t, encoder.Error)
	})

	t.Run("encode simple string", func(t *testing.T) {
		encoder := NewStdEncoder()
		original := []byte("Hello")
		encoded := encoder.Encode(original)
		assert.Equal(t, []byte("%69 VDL2"), encoded)
		assert.Nil(t, encoder.Error)
	})

	t.Run("encode with different byte counts", func(t *testing.T) {
		encoder := NewStdEncoder()

		// Test single byte
		encoded := encoder.Encode([]byte{42})
		assert.Equal(t, []byte(".0"), encoded)
		assert.Nil(t, encoder.Error)

		// Test two bytes
		encoded = encoder.Encode([]byte{42, 43})
		assert.Equal(t, []byte("+E5"), encoded)
		assert.Nil(t, encoder.Error)

		// Test three bytes
		encoded = encoder.Encode([]byte{42, 43, 44})
		assert.Equal(t, []byte("+E5:0"), encoded)
		assert.Nil(t, encoder.Error)

		// Test four bytes
		encoded = encoder.Encode([]byte{42, 43, 44, 45})
		assert.Equal(t, []byte("+E5EQ5"), encoded)
		assert.Nil(t, encoder.Error)

		// Test five bytes
		encoded = encoder.Encode([]byte{42, 43, 44, 45, 46})
		assert.Equal(t, []byte("+E5EQ511"), encoded)
		assert.Nil(t, encoder.Error)
	})

	t.Run("encode all zeros", func(t *testing.T) {
		encoder := NewStdEncoder()
		original := []byte{0, 0, 0, 0}
		encoded := encoder.Encode(original)
		assert.Equal(t, []byte("000000"), encoded)
		assert.Nil(t, encoder.Error)
	})

	t.Run("encode unicode string", func(t *testing.T) {
		encoder := NewStdEncoder()
		original := []byte("你好世界")
		encoded := encoder.Encode(original)
		assert.Equal(t, []byte("C-SEFK*.K7-SL3JY+I"), encoded)
		assert.Nil(t, encoder.Error)
	})

	t.Run("encode binary data", func(t *testing.T) {
		encoder := NewStdEncoder()
		original := []byte{0x00, 0x01, 0x02, 0xFF, 0xFE, 0xFD}
		encoded := encoder.Encode(original)
		assert.Equal(t, []byte("1002H0RAW"), encoded)
		assert.Nil(t, encoder.Error)
	})

	t.Run("encode large data", func(t *testing.T) {
		encoder := NewStdEncoder()
		original := bytes.Repeat([]byte("Hello, World! "), 100)
		encoded := encoder.Encode(original)
		assert.NotEmpty(t, encoded)
		assert.Nil(t, encoder.Error)
	})

	t.Run("encode with leading zeros", func(t *testing.T) {
		encoder := NewStdEncoder()
		input := []byte{0x00, 0x00, 0x01, 0x02, 0x03}
		result := encoder.Encode(input)
		assert.Equal(t, []byte("000X5030"), result)
		assert.Nil(t, encoder.Error)
	})

	t.Run("write multiple times", func(t *testing.T) {
		file := mock.NewFile(nil, "test.txt")
		defer file.Close()
		encoder := NewStreamEncoder(file)

		data1 := []byte("hello")
		data2 := []byte(" world")

		n1, err1 := encoder.Write(data1)
		n2, err2 := encoder.Write(data2)

		assert.Equal(t, 5, n1)
		assert.Nil(t, err1)
		assert.Equal(t, 6, n2)
		assert.Nil(t, err2)

		err := encoder.Close()
		assert.Nil(t, err)
		assert.Equal(t, "+8D VD82EK4F.KEA2", string(file.Bytes()))
	})

	t.Run("close with data success", func(t *testing.T) {
		file := mock.NewFile(nil, "test.txt")
		defer file.Close()
		encoder := NewStreamEncoder(file)

		encoder.Write([]byte("test"))
		err := encoder.Close()

		assert.Nil(t, err)
		assert.Equal(t, "7WE QE", string(file.Bytes()))
	})

	t.Run("close with single byte", func(t *testing.T) {
		file := mock.NewFile(nil, "test.txt")
		defer file.Close()
		encoder := NewStreamEncoder(file)

		encoder.Write([]byte("a"))
		err := encoder.Close()

		assert.Nil(t, err)
		assert.Equal(t, "72", string(file.Bytes()))
	})

	t.Run("close with two bytes", func(t *testing.T) {
		file := mock.NewFile(nil, "test.txt")
		defer file.Close()
		encoder := NewStreamEncoder(file)

		encoder.Write([]byte("ab"))
		err := encoder.Close()

		assert.Nil(t, err)
		assert.Equal(t, "0EC", string(file.Bytes()))
	})

	t.Run("close with data", func(t *testing.T) {
		file := mock.NewFile(nil, "test.txt")
		defer file.Close()
		encoder := NewStreamEncoder(file)

		encoder.Write([]byte("hello"))
		err := encoder.Close()

		assert.Nil(t, err)
		assert.Equal(t, "+8D VDL2", string(file.Bytes()))
	})

	// Test getOutputSize with zero length input
	t.Run("getOutputSize zero length", func(t *testing.T) {
		encoder := NewStdEncoder()
		result := encoder.Encode([]byte{})
		assert.Nil(t, result)
		assert.Equal(t, 0, len(result))
	})

	// Test getOutputSize function directly for 100% coverage
	t.Run("getOutputSize function direct test", func(t *testing.T) {
		encoder := NewStdEncoder()

		// Test with zero length (this branch is logically unreachable, but we test it for coverage)
		// Since getOutputSize is a private method, we can't call it directly
		// Instead, let's test the edge case by creating a very specific scenario

		// Test with 1 byte input (should produce 2 characters)
		result := encoder.Encode([]byte{42})
		assert.Equal(t, 2, len(result))

		// Test with 2 bytes input (should produce 3 characters)
		result = encoder.Encode([]byte{42, 43})
		assert.Equal(t, 3, len(result))

		// Test with 3 bytes input (should produce 5 characters: 3 + 2)
		result = encoder.Encode([]byte{42, 43, 44})
		assert.Equal(t, 5, len(result))

		// Test with 4 bytes input (2 pairs, should produce 6 characters)
		result = encoder.Encode([]byte{42, 43, 44, 45})
		assert.Equal(t, 6, len(result))

		// Test with 5 bytes input (2 pairs + 1 single, should produce 8 characters)
		result = encoder.Encode([]byte{42, 43, 44, 45, 46})
		assert.Equal(t, 8, len(result))

		// Test with 6 bytes input (3 pairs, should produce 9 characters)
		result = encoder.Encode([]byte{42, 43, 44, 45, 46, 47})
		assert.Equal(t, 9, len(result))

		// Test with 7 bytes input (3 pairs + 1 single, should produce 11 characters)
		result = encoder.Encode([]byte{42, 43, 44, 45, 46, 47, 48})
		assert.Equal(t, 11, len(result))

		// Test with 8 bytes input (4 pairs, should produce 12 characters)
		result = encoder.Encode([]byte{42, 43, 44, 45, 46, 47, 48, 49})
		assert.Equal(t, 12, len(result))

		// Test with 9 bytes input (4 pairs + 1 single, should produce 14 characters)
		result = encoder.Encode([]byte{42, 43, 44, 45, 46, 47, 48, 49, 50})
		assert.Equal(t, 14, len(result))

		// Test with 10 bytes input (5 pairs, should produce 15 characters)
		result = encoder.Encode([]byte{42, 43, 44, 45, 46, 47, 48, 49, 50, 51})
		assert.Equal(t, 15, len(result))
	})
}

func TestStdDecoder_Decode(t *testing.T) {
	t.Run("decode empty input", func(t *testing.T) {
		decoder := NewStdDecoder()
		result, err := decoder.Decode([]byte{})
		assert.Nil(t, err)
		assert.Nil(t, result)
	})

	t.Run("decode simple string", func(t *testing.T) {
		decoder := NewStdDecoder()
		encoded := []byte("%69 VDL2")
		decoded, err := decoder.Decode(encoded)
		assert.Nil(t, err)
		assert.Equal(t, []byte("Hello"), decoded)
	})

	t.Run("decode with different byte counts", func(t *testing.T) {
		decoder := NewStdDecoder()

		// Test single byte
		encoded := []byte(".0")
		decoded, err := decoder.Decode(encoded)
		assert.Nil(t, err)
		assert.Equal(t, []byte{42}, decoded)

		// Test two bytes
		encoded = []byte("+E5")
		decoded, err = decoder.Decode(encoded)
		assert.Nil(t, err)
		assert.Equal(t, []byte{42, 43}, decoded)

		// Test three bytes
		encoded = []byte("+E5:0")
		decoded, err = decoder.Decode(encoded)
		assert.Nil(t, err)
		assert.Equal(t, []byte{42, 43, 44}, decoded)

		// Test four bytes
		encoded = []byte("+E5EQ5")
		decoded, err = decoder.Decode(encoded)
		assert.Nil(t, err)
		assert.Equal(t, []byte{42, 43, 44, 45}, decoded)

		// Test five bytes
		encoded = []byte("+E5EQ511")
		decoded, err = decoder.Decode(encoded)
		assert.Nil(t, err)
		assert.Equal(t, []byte{42, 43, 44, 45, 46}, decoded)
	})

	t.Run("decode all zeros", func(t *testing.T) {
		decoder := NewStdDecoder()
		encoded := []byte("000000")
		decoded, err := decoder.Decode(encoded)
		assert.Nil(t, err)
		assert.Equal(t, []byte{0, 0, 0, 0}, decoded)
	})

	t.Run("decode unicode string", func(t *testing.T) {
		decoder := NewStdDecoder()
		encoded := []byte("C-SEFK*.K7-SL3JY+I")
		decoded, err := decoder.Decode(encoded)
		assert.Nil(t, err)
		assert.Equal(t, []byte("你好世界"), decoded)
	})

	t.Run("decode binary data", func(t *testing.T) {
		decoder := NewStdDecoder()
		encoded := []byte("1002H0RAW")
		decoded, err := decoder.Decode(encoded)
		assert.Nil(t, err)
		assert.Equal(t, []byte{0x00, 0x01, 0x02, 0xFF, 0xFE, 0xFD}, decoded)
	})

	t.Run("decode large data", func(t *testing.T) {
		decoder := NewStdDecoder()
		original := strings.Repeat("Hello, World! ", 100)
		encoder := NewStdEncoder()
		encoded := encoder.Encode([]byte(original))
		decoded, err := decoder.Decode(encoded)
		assert.Nil(t, err)
		assert.Equal(t, []byte(original), decoded)
	})

	t.Run("decode value exceeds maxUint16", func(t *testing.T) {
		decoder := NewStdDecoder()
		result, err := decoder.Decode([]byte(":::"))
		assert.Nil(t, result)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "illegal data")
	})

	t.Run("decode value exceeds 255", func(t *testing.T) {
		decoder := NewStdDecoder()
		result, err := decoder.Decode([]byte("::"))
		assert.Nil(t, result)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "illegal data")
	})

	t.Run("decode with unicode character", func(t *testing.T) {
		decoder := NewStdDecoder()
		// 0x7F is not part of the base45 alphabet, so decoding must fail.
		unicodeInput := []byte{'A', 0x7F, 'C'}

		result, err := decoder.Decode(unicodeInput)
		assert.Nil(t, result)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "invalid character")
	})
}

func TestStdEncoderDecoder_ErrorFlags(t *testing.T) {
	t.Run("encoder with existing error", func(t *testing.T) {
		enc := NewStdEncoder()
		enc.Error = errors.New("preset error")
		out := enc.Encode([]byte("hello"))
		assert.Nil(t, out)
	})

	t.Run("decoder with existing error", func(t *testing.T) {
		dec := NewStdDecoder()
		dec.Error = errors.New("preset error")
		out, err := dec.Decode([]byte("%69 VDL2"))
		assert.Nil(t, out)
		assert.EqualError(t, err, "preset error")
	})
}

func TestInternalSizeHelpers(t *testing.T) {
	t.Run("encoder.getOutputSize direct", func(t *testing.T) {
		enc := NewStdEncoder()
		// Cover inputLen==0 branch
		sz0 := enc.getOutputSize(0)
		assert.Equal(t, 0, sz0)
		// Regular branch: even/odd length
		assert.Equal(t, 3, enc.getOutputSize(2))
		assert.Equal(t, 5, enc.getOutputSize(3))
	})

	t.Run("decoder.getDecodedSize direct", func(t *testing.T) {
		dec := NewStdDecoder()
		// Cover encodedLen==0 branch
		sz0 := dec.getDecodedSize(0)
		assert.Equal(t, 0, sz0)
		// Regular branch: multiples of 3 and remainder of 2
		assert.Equal(t, 2, dec.getDecodedSize(3))
		assert.Equal(t, 1, dec.getDecodedSize(2))
		assert.Equal(t, 3, dec.getDecodedSize(5))
		// Additional coverage: remainder of 1 is invalid, but function behavior should be groups*2 + 0
		assert.Equal(t, 2, dec.getDecodedSize(4))
	})
}

func TestStreamEncoder_Write(t *testing.T) {
	t.Run("write data", func(t *testing.T) {
		file := mock.NewFile(nil, "test.txt")
		defer file.Close()
		encoder := NewStreamEncoder(file)

		data := []byte("hello")
		n, err := encoder.Write(data)

		assert.Equal(t, 5, n)
		assert.Nil(t, err)
	})

	t.Run("write multiple times", func(t *testing.T) {
		file := mock.NewFile(nil, "test.txt")
		defer file.Close()
		encoder := NewStreamEncoder(file)

		data1 := []byte("hello")
		data2 := []byte(" world")

		n1, err1 := encoder.Write(data1)
		n2, err2 := encoder.Write(data2)

		assert.Equal(t, 5, n1)
		assert.Nil(t, err1)
		assert.Equal(t, 6, n2)
		assert.Nil(t, err2)
	})

	t.Run("write with error", func(t *testing.T) {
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
		encoder := NewStreamEncoder(file)

		var data []byte
		n, err := encoder.Write(data)

		assert.Equal(t, 0, n)
		assert.Nil(t, err)
	})

	t.Run("write with writer error", func(t *testing.T) {
		// Test that Write properly handles writer errors
		errorWriter := mock.NewErrorWriteCloser(errors.New("writer error"))
		encoder := NewStreamEncoder(errorWriter)

		// Write data that will trigger encoding and writing
		data := []byte("ab") // 2 bytes = complete pair
		n, err := encoder.Write(data)

		assert.Equal(t, 2, n)
		assert.Error(t, err)
		assert.Equal(t, "writer error", err.Error())
	})

	t.Run("write with remainder buffering", func(t *testing.T) {
		file := mock.NewFile(nil, "test.txt")
		defer file.Close()
		encoder := NewStreamEncoder(file)

		// Write 1 byte (incomplete pair)
		data1 := []byte("a")
		n1, err1 := encoder.Write(data1)
		assert.Equal(t, 1, n1)
		assert.Nil(t, err1)
		assert.Empty(t, string(file.Bytes())) // Nothing written yet

		// Write 1 more byte to complete the pair
		data2 := []byte("b")
		n2, err2 := encoder.Write(data2)
		assert.Equal(t, 1, n2)
		assert.Nil(t, err2)
		assert.Equal(t, "0EC", string(file.Bytes())) // Now the pair is encoded

		// Close to handle any remaining bytes
		err := encoder.Close()
		assert.Nil(t, err)
	})

	t.Run("write with buffer and new data combination", func(t *testing.T) {
		file := mock.NewFile(nil, "test.txt")
		defer file.Close()
		encoder := NewStreamEncoder(file)

		// Write 1 byte (buffered)
		data1 := []byte("a")
		n1, err1 := encoder.Write(data1)
		assert.Equal(t, 1, n1)
		assert.Nil(t, err1)
		assert.Empty(t, string(file.Bytes()))

		// Write 3 bytes (1 buffered + 3 new = 4 bytes = 2 pairs)
		data2 := []byte("bcd")
		n2, err2 := encoder.Write(data2)
		assert.Equal(t, 3, n2)
		assert.Nil(t, err2)
		// Should have encoded 2 pairs: "ab" and "cd"
		assert.Contains(t, string(file.Bytes()), "0EC") // "ab" encoded
	})
}

func TestStreamEncoder_Close(t *testing.T) {
	t.Run("close with data", func(t *testing.T) {
		file := mock.NewFile(nil, "test.txt")
		defer file.Close()
		encoder := NewStreamEncoder(file)

		encoder.Write([]byte("hello"))
		err := encoder.Close()

		assert.Nil(t, err)
		assert.Equal(t, "+8D VDL2", string(file.Bytes()))
	})

	t.Run("close without data", func(t *testing.T) {
		file := mock.NewFile(nil, "test.txt")
		defer file.Close()
		encoder := NewStreamEncoder(file)

		err := encoder.Close()
		assert.Nil(t, err)
		assert.Empty(t, string(file.Bytes()))
	})

	t.Run("close with error", func(t *testing.T) {
		encoder := &StreamEncoder{Error: errors.New("test error")}

		err := encoder.Close()
		assert.Error(t, err)
		assert.Equal(t, "test error", err.Error())
	})

	t.Run("close with write error", func(t *testing.T) {
		// Test that Close properly handles write errors when encoding remaining bytes
		errorWriter := mock.NewErrorWriteCloser(errors.New("write error"))
		encoder := NewStreamEncoder(errorWriter)

		// Write a single byte that will be buffered
		n, err := encoder.Write([]byte("h")) // 1 byte = incomplete pair
		assert.Equal(t, 1, n)
		assert.Nil(t, err) // Write should succeed as it only buffers

		// Close should fail when trying to encode the remaining byte
		err = encoder.Close()
		assert.Error(t, err)
		assert.Equal(t, "write error", err.Error())
	})
}

func TestStreamDecoder_Read(t *testing.T) {
	t.Run("read decoded data", func(t *testing.T) {
		encoded := "+8D VDL2"
		file := mock.NewFile([]byte(encoded), "test.txt")
		defer file.Close()
		decoder := NewStreamDecoder(file)

		// The complete groups are returned first, the trailing
		// 2-character group once EOF has been seen.
		buf := make([]byte, 10)
		n, err := decoder.Read(buf)
		assert.Equal(t, 4, n)
		assert.Nil(t, err)
		assert.Equal(t, []byte("hell"), buf[:n])

		n, err = decoder.Read(buf)
		assert.Equal(t, 1, n)
		assert.Nil(t, err)
		assert.Equal(t, []byte("o"), buf[:n])

		n, err = decoder.Read(buf)
		assert.Equal(t, 0, n)
		assert.Equal(t, io.EOF, err)
	})

	t.Run("read with large buffer", func(t *testing.T) {
		encoded := "+8D VDL2"
		file := mock.NewFile([]byte(encoded), "test.txt")
		defer file.Close()
		decoder := NewStreamDecoder(file)

		result, err := io.ReadAll(decoder)
		assert.Nil(t, err)
		assert.Equal(t, []byte("hello"), result)
	})

	t.Run("read with small buffer", func(t *testing.T) {
		encoded := "+8D VDL2"
		file := mock.NewFile([]byte(encoded), "test.txt")
		defer file.Close()
		decoder := NewStreamDecoder(file)

		buf := make([]byte, 3)
		n, err := decoder.Read(buf)

		assert.Equal(t, 3, n)
		assert.Nil(t, err)
		assert.Equal(t, []byte("hel"), buf)

		rest, err2 := io.ReadAll(decoder)
		assert.Nil(t, err2)
		assert.Equal(t, []byte("lo"), rest)
	})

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

	t.Run("read with error", func(t *testing.T) {
		decoder := &StreamDecoder{Error: errors.New("test error")}

		buf := make([]byte, 10)
		n, err := decoder.Read(buf)

		assert.Equal(t, 0, n)
		assert.Error(t, err)
		assert.Equal(t, "test error", err.Error())
	})

	t.Run("read with decode error", func(t *testing.T) {
		file := mock.NewFile([]byte("ABC DEF"), "test.txt")
		defer file.Close()
		decoder := NewStreamDecoder(file)

		// The two complete groups decode fine, the 1-character
		// remainder is reported as an invalid length at EOF.
		result, err := io.ReadAll(decoder)
		assert.Equal(t, 4, len(result))
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "invalid length")
	})

	t.Run("read with reader error", func(t *testing.T) {
		errorReader := mock.NewErrorFile(errors.New("read error"))
		decoder := NewStreamDecoder(errorReader)

		buf := make([]byte, 10)
		n, err := decoder.Read(buf)

		assert.Equal(t, 0, n)
		assert.Error(t, err)
		assert.Equal(t, "read error", err.Error())
	})

	t.Run("read eof", func(t *testing.T) {
		file := mock.NewFile([]byte{}, "test.txt")
		defer file.Close()
		decoder := NewStreamDecoder(file)

		buf := make([]byte, 10)
		n, err := decoder.Read(buf)

		assert.Equal(t, 0, n)
		assert.Equal(t, io.EOF, err)
	})
}

func TestStdError(t *testing.T) {
	t.Run("decode invalid character", func(t *testing.T) {
		decoder := NewStdDecoder()
		result, err := decoder.Decode([]byte("invalid!"))
		assert.Error(t, err)
		assert.Nil(t, result)
	})

	t.Run("decode invalid padding", func(t *testing.T) {
		decoder := NewStdDecoder()
		result, err := decoder.Decode([]byte("ABC!"))
		assert.Error(t, err)
		assert.Nil(t, result)
	})

	t.Run("encoder invalid alphabet", func(t *testing.T) {
		encoder := NewStdEncoder()
		// Create encoder with invalid alphabet length
		encoder.alphabet = "invalid"
		// The encoder will not validate alphabet length in Encode method
		// So we just test that it works with the invalid alphabet
		result := encoder.Encode([]byte("hello"))
		assert.NotNil(t, result)
		assert.Nil(t, encoder.Error)
	})

	t.Run("decoder invalid alphabet", func(t *testing.T) {
		decoder := NewStdDecoder()
		// Create decoder with invalid alphabet length
		decoder.alphabet = "invalid"
		// The decoder will not validate alphabet length in Decode method
		// So we just test that it works with the invalid alphabet
		result, err := decoder.Decode([]byte("ABC"))
		assert.NotNil(t, result)
		assert.Nil(t, err)
		assert.Nil(t, decoder.Error)
	})

	t.Run("invalid length error message", func(t *testing.T) {
		err := InvalidLengthError{Length: 3, Mod: 3}
		expected := "coding/base45: invalid length n=3. It should be n mod 3 = [0, 2] NOT n mod 3 = 3"
		assert.Equal(t, expected, err.Error())
	})

	t.Run("invalid character error message", func(t *testing.T) {
		err := InvalidCharacterError{Char: '!', Position: 5}
		expected := "coding/base45: invalid character ! at position: 5"
		assert.Equal(t, expected, err.Error())
	})

	t.Run("corrupt input error message", func(t *testing.T) {
		err := CorruptInputError(5)
		expected := "coding/base45: illegal data at input byte 5"
		assert.Equal(t, expected, err.Error())
	})
}

// TestStreamDecoder_LargeInput is a regression test for a streaming decode bug:
// the StreamDecoder used to decode each fixed-size read (up to 1024 bytes)
// independently. Because base45 requires the whole encoded length to be
// congruent to 0 or 2 modulo 3, a read that returned 1024 bytes (1024 mod 3 = 1)
// was rejected with InvalidLengthError, so any encoded stream larger than the
// read buffer could not be decoded even though it was valid. The decoder must
// round-trip encoded input of any size produced by the StreamEncoder.
func TestStreamDecoder_LargeInput(t *testing.T) {
	// Encoded length exceeds the former 1024-byte read buffer for all of these.
	for _, size := range []int{683, 700, 1024, 2048, 5000} {
		t.Run("roundtrip", func(t *testing.T) {
			original := make([]byte, size)
			for i := range original {
				original[i] = byte(i * 7)
			}

			var encoded bytes.Buffer
			encoder := NewStreamEncoder(&encoded)
			_, err := encoder.Write(original)
			assert.Nil(t, err)
			assert.Nil(t, encoder.Close())
			assert.Greater(t, encoded.Len(), 1024)

			file := mock.NewFile(encoded.Bytes(), "large.txt")
			defer file.Close()
			decoder := NewStreamDecoder(file)

			decoded, err := io.ReadAll(decoder)
			assert.Nil(t, err)
			assert.Equal(t, original, decoded)
		})
	}
}

// chunkReader returns the configured steps one per Read call, so a test can
// control chunk boundaries and inject errors (optionally together with data).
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

func encodeStream(t *testing.T, src []byte) []byte {
	var buf bytes.Buffer
	encoder := NewStreamEncoder(&buf)
	_, err := encoder.Write(src)
	assert.Nil(t, err)
	assert.Nil(t, encoder.Close())
	return buf.Bytes()
}

func TestStreamDecoder_Incremental(t *testing.T) {
	original := []byte("dongle base45 streaming!") // even length
	oddOriginal := []byte("dongle base45 stream")[:19]

	t.Run("every chunk boundary", func(t *testing.T) {
		for _, src := range [][]byte{original, oddOriginal} {
			encoded := string(encodeStream(t, src))
			for i := 0; i <= len(encoded); i++ {
				for j := i; j <= len(encoded); j++ {
					r := &chunkReader{steps: []chunkStep{
						{data: encoded[:i]}, {data: encoded[i:j]}, {data: encoded[j:]},
					}}
					decoded, err := io.ReadAll(NewStreamDecoder(r))
					assert.Nil(t, err)
					assert.Equal(t, src, decoded)
				}
			}
		}
	})

	t.Run("iotest readers", func(t *testing.T) {
		src := make([]byte, 3001)
		for i := range src {
			src[i] = byte(i * 13)
		}
		encoded := encodeStream(t, src)
		readers := map[string]func(io.Reader) io.Reader{
			"one byte": iotest.OneByteReader,
			"half":     iotest.HalfReader,
			"data err": iotest.DataErrReader,
		}
		for name, wrap := range readers {
			t.Run(name, func(t *testing.T) {
				decoded, err := io.ReadAll(NewStreamDecoder(wrap(bytes.NewReader(encoded))))
				assert.Nil(t, err)
				assert.Equal(t, src, decoded)
			})
		}
		assert.Nil(t, iotest.TestReader(NewStreamDecoder(bytes.NewReader(encoded)), src))
	})

	t.Run("pipe that remains open", func(t *testing.T) {
		pr, pw := io.Pipe()
		defer pr.Close()
		decoder := NewStreamDecoder(pr)

		go func() {
			// Write a complete group plus one character of the next one
			// and keep the pipe open.
			_, _ = pw.Write([]byte("+8D "))
		}()

		buf := make([]byte, 10)
		n, err := decoder.Read(buf)
		assert.Nil(t, err)
		assert.Equal(t, []byte("he"), buf[:n])

		go func() {
			_, _ = pw.Write([]byte("VDL2"))
			_ = pw.Close()
		}()

		rest, err := io.ReadAll(decoder)
		assert.Nil(t, err)
		assert.Equal(t, []byte("llo"), rest)
	})

	t.Run("final group of two characters", func(t *testing.T) {
		r := &chunkReader{steps: []chunkStep{{data: "+8D"}, {data: " "}, {data: "VD"}, {data: "L2"}}}
		decoded, err := io.ReadAll(NewStreamDecoder(r))
		assert.Nil(t, err)
		assert.Equal(t, []byte("hello"), decoded)
	})

	t.Run("final group of one character", func(t *testing.T) {
		r := &chunkReader{steps: []chunkStep{{data: "+8D"}, {data: " VD"}, {data: "L"}}}
		decoder := NewStreamDecoder(r)
		decoded, err := io.ReadAll(decoder)
		assert.Equal(t, []byte("hell"), decoded)
		assert.Equal(t, InvalidLengthError{Length: 7, Mod: 1}, err)
		// The error is sticky
		_, err = decoder.Read(make([]byte, 1))
		assert.Equal(t, InvalidLengthError{Length: 7, Mod: 1}, err)
	})

	t.Run("invalid character position in a later chunk", func(t *testing.T) {
		r := &chunkReader{steps: []chunkStep{{data: "+8D"}, {data: " V!"}}}
		decoded, err := io.ReadAll(NewStreamDecoder(r))
		assert.Equal(t, []byte("he"), decoded)
		assert.Equal(t, InvalidCharacterError{Char: '!', Position: 5}, err)
	})

	t.Run("error partway through reading", func(t *testing.T) {
		r := &chunkReader{steps: []chunkStep{
			{data: "+8"},
			{data: "D ", err: assert.AnError},
			{data: "VDL2"},
		}}
		decoder := NewStreamDecoder(r)
		buf := make([]byte, 10)

		// The complete group read together with the error is returned first
		n, err := decoder.Read(buf)
		assert.Nil(t, err)
		assert.Equal(t, []byte("he"), buf[:n])

		// Then the reader error is reported
		n, err = decoder.Read(buf)
		assert.Equal(t, 0, n)
		assert.Equal(t, assert.AnError, err)

		// Retrying continues without losing the buffered " "
		rest, err := io.ReadAll(decoder)
		assert.Nil(t, err)
		assert.Equal(t, []byte("llo"), rest)
	})

	t.Run("error with an incomplete group only", func(t *testing.T) {
		r := &chunkReader{steps: []chunkStep{
			{data: "+8", err: assert.AnError},
			{data: "D VDL2"},
		}}
		decoder := NewStreamDecoder(r)
		n, err := decoder.Read(make([]byte, 10))
		assert.Equal(t, 0, n)
		assert.Equal(t, assert.AnError, err)

		rest, err := io.ReadAll(decoder)
		assert.Nil(t, err)
		assert.Equal(t, []byte("hello"), rest)
	})

	t.Run("data returned together with EOF", func(t *testing.T) {
		r := &chunkReader{steps: []chunkStep{{data: "+8D VDL2", err: io.EOF}}}
		decoded, err := io.ReadAll(NewStreamDecoder(r))
		assert.Nil(t, err)
		assert.Equal(t, []byte("hello"), decoded)
	})
}

func TestStreamError(t *testing.T) {
	t.Run("stream encoder close with writer error", func(t *testing.T) {
		errorWriter := mock.NewErrorWriteCloser(assert.AnError)
		encoder := NewStreamEncoder(errorWriter)
		// Write a single byte that will be buffered (not immediately encoded)
		_, err := encoder.Write([]byte("t"))
		assert.NoError(t, err)

		// Close should fail when trying to encode the buffered byte
		err = encoder.Close()
		assert.Equal(t, assert.AnError, err)
	})

	t.Run("stream decoder with reader error", func(t *testing.T) {
		errorReader := mock.NewErrorFile(assert.AnError)
		decoder := NewStreamDecoder(errorReader)

		buf := make([]byte, 10)
		n, err := decoder.Read(buf)
		assert.Equal(t, assert.AnError, err)
		assert.Equal(t, 0, n)
	})

	t.Run("stream decoder with decode error", func(t *testing.T) {
		file := mock.NewFile([]byte("invalid!"), "test.txt")
		defer file.Close()
		decoder := NewStreamDecoder(file)

		buf := make([]byte, 10)
		n, err := decoder.Read(buf)
		assert.Error(t, err)
		assert.Equal(t, 0, n)
	})

	t.Run("stream decoder with mock error reader", func(t *testing.T) {
		errorReader := mock.NewErrorReadWriteCloser(assert.AnError)
		decoder := NewStreamDecoder(errorReader)

		buf := make([]byte, 10)
		n, err := decoder.Read(buf)
		assert.Equal(t, assert.AnError, err)
		assert.Equal(t, 0, n)
	})

	t.Run("read with invalid data", func(t *testing.T) {
		file := mock.NewFile([]byte("invalid!"), "test.txt")
		defer file.Close()
		decoder := NewStreamDecoder(file)

		buf := make([]byte, 10)
		n, err := decoder.Read(buf)
		assert.Error(t, err)
		assert.Equal(t, 0, n)
	})

	t.Run("stream encoder with existing error", func(t *testing.T) {
		file := mock.NewFile(nil, "test.txt")
		defer file.Close()
		encoder := NewStreamEncoder(file)
		encoder.(*StreamEncoder).Error = assert.AnError

		n, err := encoder.Write([]byte("test"))
		assert.Error(t, err)
		assert.Equal(t, 0, n)
	})

	t.Run("stream encoder close with existing error", func(t *testing.T) {
		file := mock.NewFile(nil, "test.txt")
		defer file.Close()
		encoder := NewStreamEncoder(file)
		encoder.(*StreamEncoder).Error = assert.AnError

		err := encoder.Close()
		assert.Error(t, err)
	})

	t.Run("stream decoder with existing error", func(t *testing.T) {
		file := mock.NewFile([]byte("test"), "test.txt")
		defer file.Close()
		decoder := NewStreamDecoder(file)
		decoder.(*StreamDecoder).Error = assert.AnError

		buf := make([]byte, 10)
		n, err := decoder.Read(buf)
		assert.Error(t, err)
		assert.Equal(t, 0, n)
	})
}

// TestDecodeInvalidCharacterPositions tests invalid characters at different positions
func TestDecodeInvalidCharacterPositions(t *testing.T) {
	t.Run("decode with invalid third character in triplet", func(t *testing.T) {
		decoder := NewStdDecoder()
		// Create input with invalid character at position 2 (third character)
		input := []byte("AB\x7F") // \x7F is not in base45 alphabet
		result, err := decoder.Decode(input)
		assert.Nil(t, result)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "invalid character")
		assert.Contains(t, err.Error(), "position: 2")
	})

	t.Run("decode with invalid first character in pair", func(t *testing.T) {
		decoder := NewStdDecoder()
		// Create input with 2 characters where first is invalid
		input := []byte("\x7FA") // \x7F is not in base45 alphabet
		result, err := decoder.Decode(input)
		assert.Nil(t, result)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "invalid character")
		assert.Contains(t, err.Error(), "position: 0")
	})

	t.Run("decode with invalid second character in pair", func(t *testing.T) {
		decoder := NewStdDecoder()
		// Create input with 2 characters where second is invalid
		input := []byte("A\x7F") // \x7F is not in base45 alphabet
		result, err := decoder.Decode(input)
		assert.Nil(t, result)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "invalid character")
		assert.Contains(t, err.Error(), "position: 1")
	})
}

// TestStreamDecoderInternalDecode tests StreamDecoder.decode internal method
func TestStreamDecoderInternalDecode(t *testing.T) {
	t.Run("decode empty data through stream decoder", func(t *testing.T) {
		// Create a stream decoder that will call decode with empty data
		file := mock.NewFile([]byte(""), "test.txt")
		defer file.Close()
		decoder := NewStreamDecoder(file)

		buf := make([]byte, 10)
		n, err := decoder.Read(buf)
		assert.Equal(t, 0, n)
		assert.Equal(t, io.EOF, err)
	})

	t.Run("stream decode with invalid second character in triplet", func(t *testing.T) {
		// Create input with invalid character at position 1
		encoded := []byte("A\x7FB")
		file := mock.NewFile(encoded, "test.txt")
		defer file.Close()
		decoder := NewStreamDecoder(file)

		buf := make([]byte, 10)
		n, err := decoder.Read(buf)
		assert.Equal(t, 0, n)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "invalid character")
	})

	t.Run("stream decode with invalid third character in triplet", func(t *testing.T) {
		// Create input with invalid character at position 2
		encoded := []byte("AB\x7F")
		file := mock.NewFile(encoded, "test.txt")
		defer file.Close()
		decoder := NewStreamDecoder(file)

		buf := make([]byte, 10)
		n, err := decoder.Read(buf)
		assert.Equal(t, 0, n)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "invalid character")
	})

	t.Run("stream decode with value exceeding maxUint16", func(t *testing.T) {
		// Create triplet that decodes to value > 0xFFFF
		encoded := []byte(":::") // All colons (value 44 in base45)
		file := mock.NewFile(encoded, "test.txt")
		defer file.Close()
		decoder := NewStreamDecoder(file)

		buf := make([]byte, 10)
		n, err := decoder.Read(buf)
		assert.Equal(t, 0, n)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "illegal data")
	})

	t.Run("stream decode with invalid first character in pair", func(t *testing.T) {
		// Create pair with invalid first character
		encoded := []byte("\x7FA")
		file := mock.NewFile(encoded, "test.txt")
		defer file.Close()
		decoder := NewStreamDecoder(file)

		buf := make([]byte, 10)
		n, err := decoder.Read(buf)
		assert.Equal(t, 0, n)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "invalid character")
	})

	t.Run("stream decode with invalid second character in pair", func(t *testing.T) {
		// Create pair with invalid second character
		encoded := []byte("A\x7F")
		file := mock.NewFile(encoded, "test.txt")
		defer file.Close()
		decoder := NewStreamDecoder(file)

		buf := make([]byte, 10)
		n, err := decoder.Read(buf)
		assert.Equal(t, 0, n)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "invalid character")
	})

	t.Run("stream decode with value exceeding 255 in pair", func(t *testing.T) {
		// Create pair that decodes to value > 255
		encoded := []byte("::") // Two colons
		file := mock.NewFile(encoded, "test.txt")
		defer file.Close()
		decoder := NewStreamDecoder(file)

		buf := make([]byte, 10)
		n, err := decoder.Read(buf)
		assert.Equal(t, 0, n)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "illegal data")
	})
}
