// Package base45 implements base45 encoding and decoding with streaming support.
// It provides base45 encoding as defined in RFC 9285, which is designed for
// efficient encoding of binary data using a 45-character alphabet.
package base45

import (
	"io"
)

const (
	// baseRadix represents the base45 radix used in encoding/decoding calculations
	baseRadix = 45
	// baseSquare represents base45 squared (45^2) for efficient encoding of 2-byte sequences
	baseSquare = 45 * 45
	// maxUint16 represents the maximum value for uint16, used for validation
	maxUint16 = 0xFFFF
)

// StdAlphabet is the standard base45 alphabet as defined in RFC 9285.
// It includes digits 0-9, uppercase letters A-Z, and special characters
// space, $, %, *, +, -, ., /, and : for a total of 45 characters.
var StdAlphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:"

// stdDecodeMap is a pre-initialized global decode map to avoid repeated initialization.
var stdDecodeMap [256]byte

func init() {
	// Initialize global decode map once at package initialization
	for i := range stdDecodeMap {
		stdDecodeMap[i] = 0xFF
	}
	for i, char := range StdAlphabet {
		stdDecodeMap[byte(char)] = byte(i)
	}
}

// StdEncoder represents a base45 encoder for standard encoding operations.
// It implements the base45 encoding algorithm as specified in RFC 9285,
// providing efficient encoding of binary data to base45 strings.
type StdEncoder struct {
	encodeMap [45]byte // Lookup table for fast encoding of values to characters
	alphabet  string   // The alphabet used for encoding
	Error     error    // Error field for storing encoding errors
}

// NewStdEncoder creates a new base45 encoder using the standard alphabet.
// Initializes the encoding lookup table for efficient character mapping.
func NewStdEncoder() *StdEncoder {
	e := &StdEncoder{alphabet: StdAlphabet}
	copy(e.encodeMap[:], StdAlphabet)
	return e
}

// Encode encodes the given byte slice using base45 encoding as per RFC 9285.
// Base45 encodes 2 bytes in 3 characters, or 1 byte in 2 characters.
// The encoding process handles both even and odd-length inputs efficiently.
func (e *StdEncoder) Encode(src []byte) (dst []byte) {
	if e.Error != nil {
		return
	}
	if len(src) == 0 {
		return
	}

	// Pre-calculate output size for better memory allocation
	outputSize := e.getOutputSize(len(src))

	result := make([]byte, outputSize)
	pos := 0

	for i := 0; i < len(src); i += 2 {
		if i+1 < len(src) {
			// Two bytes: encode as uint16 using base45^2
			n := uint16(src[i])<<8 | uint16(src[i+1])
			v, x := n/baseSquare, n%baseSquare
			d, c := x/baseRadix, x%baseRadix
			result[pos] = e.encodeMap[c]
			result[pos+1] = e.encodeMap[d]
			result[pos+2] = e.encodeMap[v]
			pos += 3
		} else {
			// Single byte: encode as uint8 using base45
			n := uint16(src[i])
			d, c := n/baseRadix, n%baseRadix
			result[pos] = e.encodeMap[c]
			result[pos+1] = e.encodeMap[d]
			pos += 2
		}
	}
	return result
}

// getOutputSize calculates the output size for a given input length
func (e *StdEncoder) getOutputSize(inputLen int) int {
	if inputLen == 0 {
		return 0
	}
	// Each pair of bytes produces 3 characters, each single byte produces 2 characters
	pairs := inputLen / 2
	singles := inputLen % 2
	return pairs*3 + singles*2
}

// StdDecoder represents a base45 decoder for standard decoding operations.
// It implements the base45 decoding algorithm as specified in RFC 9285,
// providing efficient decoding of base45 strings back to binary data.
type StdDecoder struct {
	decodeMap [256]byte // Lookup table for fast decoding of characters to values
	alphabet  string    // The alphabet used for decoding
	Error     error     // Error field for storing decoding errors
}

// NewStdDecoder creates a new base45 decoder using the standard alphabet.
// Uses the pre-initialized global decode map for better performance.
func NewStdDecoder() *StdDecoder {
	d := &StdDecoder{alphabet: StdAlphabet}
	// Copy the pre-initialized global decode map
	d.decodeMap = stdDecodeMap
	return d
}

// Decode decodes the given base45-encoded byte slice back to binary data.
// Validates input length (must be congruent to 0 or 2 modulo 3) and character validity.
func (d *StdDecoder) Decode(src []byte) (dst []byte, err error) {
	if d.Error != nil {
		err = d.Error
		return
	}
	if len(src) == 0 {
		return
	}

	size := len(src)
	// Pre-allocate with estimated capacity
	estimatedSize := d.getDecodedSize(size)
	mod := size % 3
	if mod != 0 && mod != 2 {
		err = InvalidLengthError{Length: size, Mod: mod}
		return
	}

	decoded := make([]byte, estimatedSize)
	outPos := 0

	for i := 0; i < size; i += 3 {
		if i+2 < size {
			// Three characters: decode to 2 bytes
			c := d.decodeMap[src[i]]
			v := d.decodeMap[src[i+1]]
			e := d.decodeMap[src[i+2]]
			if c == 0xFF {
				err = InvalidCharacterError{Char: rune(src[i]), Position: i}
				return
			}
			if v == 0xFF {
				err = InvalidCharacterError{Char: rune(src[i+1]), Position: i + 1}
				return
			}
			if e == 0xFF {
				err = InvalidCharacterError{Char: rune(src[i+2]), Position: i + 2}
				return
			}
			n := int(c) + int(v)*baseRadix + int(e)*baseSquare
			if n > maxUint16 {
				err = CorruptInputError(int64(i / 3))
				return
			}
			decoded[outPos] = byte(n >> 8)
			decoded[outPos+1] = byte(n & 0xFF)
			outPos += 2
		} else if i+1 < size {
			// Two characters: decode to 1 byte
			c := d.decodeMap[src[i]]
			v := d.decodeMap[src[i+1]]
			if c == 0xFF {
				err = InvalidCharacterError{Char: rune(src[i]), Position: i}
				return
			}
			if v == 0xFF {
				err = InvalidCharacterError{Char: rune(src[i+1]), Position: i + 1}
				return
			}
			n := int(c) + int(v)*baseRadix
			if n > 255 {
				err = CorruptInputError(int64(i / 3))
				return
			}
			decoded[outPos] = byte(n)
			outPos++
		}
	}
	return decoded, nil
}

// getDecodedSize calculates the decoded size for a given encoded length
func (d *StdDecoder) getDecodedSize(encodedLen int) int {
	if encodedLen == 0 {
		return 0
	}
	// Each group of 3 characters produces 2 bytes, each group of 2 characters produces 1 byte
	groups := encodedLen / 3
	remainder := encodedLen % 3
	return groups*2 + remainder/2
}

// StreamEncoder represents a streaming base45 encoder that implements io.WriteCloser.
// It provides efficient encoding for large data streams by processing data
// in chunks and writing encoded output immediately.
type StreamEncoder struct {
	writer    io.Writer // Underlying writer for encoded output
	buffer    []byte    // Buffer for accumulating partial bytes (0-1 bytes)
	alphabet  string    // The alphabet used for encoding
	encodeBuf [3]byte   // Reusable buffer for encoding output
	Error     error     // Error field for storing encoding errors
}

// NewStreamEncoder creates a new streaming base45 encoder that writes encoded data
// to the provided io.Writer. The encoder uses the standard base45 alphabet.
// Returns an io.WriteCloser that can be used for streaming base45 encoding.
func NewStreamEncoder(w io.Writer) io.WriteCloser {
	return &StreamEncoder{writer: w, alphabet: StdAlphabet}
}

// Write implements the io.Writer interface for streaming base45 encoding.
// Processes data in chunks while maintaining minimal state for cross-Write calls.
// This is true streaming - processes data immediately without accumulating large buffers.
func (e *StreamEncoder) Write(p []byte) (n int, err error) {
	if e.Error != nil {
		return 0, e.Error
	}

	if len(p) == 0 {
		return 0, nil
	}

	// Combine any leftover bytes from previous write with new data
	// This is necessary for true streaming across multiple Write calls
	data := append(e.buffer, p...)
	e.buffer = nil // Clear buffer after combining

	// Process complete pairs (2 bytes = 3 characters)
	pairs := len(data) / 2
	for i := 0; i < pairs*2; i += 2 {
		// Encode 2 bytes to 3 characters
		val := uint16(data[i])<<8 | uint16(data[i+1])
		v, x := val/baseSquare, val%baseSquare
		d, c := x/baseRadix, x%baseRadix

		e.encodeBuf[0] = StdAlphabet[c]
		e.encodeBuf[1] = StdAlphabet[d]
		e.encodeBuf[2] = StdAlphabet[v]
		if _, err = e.writer.Write(e.encodeBuf[:]); err != nil {
			return len(p), err
		}
	}

	// Buffer remaining 0-1 bytes for next write or close
	remainder := len(data) % 2
	if remainder > 0 {
		e.buffer = data[len(data)-remainder:]
	}

	return len(p), nil
}

// Close implements the io.Closer interface for streaming base45 encoding.
// Encodes any remaining buffered bytes from the last Write call.
// This is the only place where we handle cross-Write state.
func (e *StreamEncoder) Close() error {
	if e.Error != nil {
		return e.Error
	}

	// Encode any remaining single byte from the last Write
	if len(e.buffer) == 1 {
		val := uint16(e.buffer[0])
		d, c := val/baseRadix, val%baseRadix
		encoded := []byte{StdAlphabet[c], StdAlphabet[d]}
		if _, err := e.writer.Write(encoded); err != nil {
			return err
		}
		e.buffer = nil
	}

	return nil
}

// StreamDecoder represents a streaming base45 decoder that implements io.Reader.
// It decodes incrementally: complete 3-character groups are decoded as soon as
// they arrive, while an incomplete group (0-2 characters) is kept across Read
// calls until more input or EOF is available.
type StreamDecoder struct {
	reader    io.Reader  // Underlying reader for encoded input
	buffer    []byte     // Buffer for decoded data not yet read
	pos       int        // Current position in the decoded buffer
	pending   []byte     // Incomplete group (0-2 characters) carried across reads
	offset    int        // Number of encoded characters already decoded
	alphabet  string     // The alphabet used for decoding
	readBuf   [1024]byte // Reusable buffer for reading encoded data
	decodeMap [256]byte  // Reusable decode map to avoid creating decoders
	readErr   error      // Non-EOF reader error deferred until decoded data is returned
	eof       bool       // Whether the underlying reader has reached EOF
	Error     error      // Error field for storing decoding errors
}

// NewStreamDecoder creates a new streaming base45 decoder that reads encoded data
// from the provided io.Reader. The decoder uses the standard base45 alphabet.
func NewStreamDecoder(r io.Reader) io.Reader {
	d := &StreamDecoder{reader: r, alphabet: StdAlphabet}
	// Initialize decode map once
	for i := range d.decodeMap {
		d.decodeMap[i] = 0xFF
	}
	for i, char := range StdAlphabet {
		d.decodeMap[byte(char)] = byte(i)
	}
	return d
}

// Read implements the io.Reader interface for streaming base45 decoding.
// Complete 3-character groups are decoded and returned as soon as they have
// been read, so the decoder does not wait for EOF. A trailing incomplete group
// is kept until more data arrives; at EOF a final 2-character group is decoded
// and a 1-character remainder is reported as an invalid length.
// If the underlying reader returns data together with an error, the data is
// decoded first and the error is returned by a later call; a non-EOF reader
// error does not discard any input, so the caller may retry.
func (d *StreamDecoder) Read(p []byte) (n int, err error) {
	if d.Error != nil {
		return 0, d.Error
	}

	for {
		// Return buffered decoded data if available
		if d.pos < len(d.buffer) {
			n = copy(p, d.buffer[d.pos:])
			d.pos += n
			return n, nil
		}
		d.buffer = d.buffer[:0]
		d.pos = 0

		// Report a reader error deferred from a previous call
		if d.readErr != nil {
			err, d.readErr = d.readErr, nil
			return 0, err
		}

		if d.eof {
			if err = d.finish(); err != nil {
				return 0, err
			}
			continue
		}

		rn, rerr := d.reader.Read(d.readBuf[:])
		if rn > 0 {
			d.pending = append(d.pending, d.readBuf[:rn]...)
			// Decode only complete groups, keep the remainder for later
			complete := len(d.pending) / 3 * 3
			if complete > 0 {
				if err = d.decode(d.pending[:complete]); err != nil {
					d.Error = err
					return 0, err
				}
				d.pending = append(d.pending[:0], d.pending[complete:]...)
			}
		}

		if rerr == io.EOF {
			d.eof = true
		} else if rerr != nil {
			if len(d.buffer) == 0 {
				return 0, rerr
			}
			d.readErr = rerr
		}
	}
}

// finish handles the incomplete group left at EOF. A 2-character group is
// decoded to a single byte, a 1-character remainder is an invalid length.
func (d *StreamDecoder) finish() error {
	switch len(d.pending) {
	case 0:
		return io.EOF
	case 2:
		if err := d.decode(d.pending); err != nil {
			d.Error = err
			return err
		}
		d.pending = d.pending[:0]
		return nil
	default:
		size := d.offset + len(d.pending)
		d.Error = InvalidLengthError{Length: size, Mod: size % 3}
		return d.Error
	}
}

// decode decodes complete base45 groups (3 characters, or a final group of
// 2 characters) and appends the result to the decoded buffer. Error positions
// are reported relative to the start of the encoded stream.
func (d *StreamDecoder) decode(src []byte) error {
	for i := 0; i < len(src); i += 3 {
		pos := d.offset + i
		if i+2 < len(src) {
			// Three characters: decode to 2 bytes
			c := d.decodeMap[src[i]]
			v := d.decodeMap[src[i+1]]
			e := d.decodeMap[src[i+2]]
			if c == 0xFF {
				return InvalidCharacterError{Char: rune(src[i]), Position: pos}
			}
			if v == 0xFF {
				return InvalidCharacterError{Char: rune(src[i+1]), Position: pos + 1}
			}
			if e == 0xFF {
				return InvalidCharacterError{Char: rune(src[i+2]), Position: pos + 2}
			}
			n := int(c) + int(v)*baseRadix + int(e)*baseSquare
			if n > maxUint16 {
				return CorruptInputError(int64(pos / 3))
			}
			d.buffer = append(d.buffer, byte(n>>8), byte(n&0xFF))
		} else if i+1 < len(src) {
			// Two characters: decode to 1 byte
			c := d.decodeMap[src[i]]
			v := d.decodeMap[src[i+1]]
			if c == 0xFF {
				return InvalidCharacterError{Char: rune(src[i]), Position: pos}
			}
			if v == 0xFF {
				return InvalidCharacterError{Char: rune(src[i+1]), Position: pos + 1}
			}
			n := int(c) + int(v)*baseRadix
			if n > 255 {
				return CorruptInputError(int64(pos / 3))
			}
			d.buffer = append(d.buffer, byte(n))
		}
	}
	d.offset += len(src)
	return nil
}
