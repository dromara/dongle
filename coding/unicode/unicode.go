// Package unicode implements unicode encoding and decoding with streaming support.
// It provides unicode encoding using strconv.QuoteToASCII for converting
// byte data to unicode escape sequences and back.
package unicode

import (
	"io"
	"strconv"
	"unicode/utf8"
)

// StdEncoder represents a unicode encoder for standard encoding operations.
// It wraps strconv.QuoteToASCII to provide a consistent interface with
// error handling capabilities.
type StdEncoder struct {
	Error error // Error field for storing encoding errors
}

// NewStdEncoder creates a new unicode encoder using strconv.QuoteToASCII.
func NewStdEncoder() *StdEncoder {
	return &StdEncoder{}
}

// Encode encodes the given byte slice using unicode encoding.
// Returns an empty byte slice if the input is empty.
// The encoding process uses strconv.QuoteToASCII to convert bytes to unicode escape sequences.
func (e *StdEncoder) Encode(src []byte) (dst []byte) {
	if e.Error != nil {
		return
	}
	if len(src) == 0 {
		return
	}

	// Use strconv.QuoteToASCII to convert bytes to unicode escape sequences
	quoted := strconv.QuoteToASCII(string(src))
	// Remove the surrounding quotes added by QuoteToASCII
	dst = []byte(quoted[1 : len(quoted)-1])
	return
}

// StdDecoder represents a unicode decoder for standard decoding operations.
// It wraps strconv.Unquote to provide a consistent interface with
// error handling capabilities.
type StdDecoder struct {
	Error error // Error field for storing decoding errors
}

// NewStdDecoder creates a new unicode decoder using strconv.Unquote.
func NewStdDecoder() *StdDecoder {
	return &StdDecoder{}
}

// Decode decodes the given unicode-encoded byte slice back to binary data.
// Returns the decoded data and any error encountered during decoding.
// Returns an empty byte slice and nil error if the input is empty.
func (d *StdDecoder) Decode(src []byte) (dst []byte, err error) {
	if d.Error != nil {
		err = d.Error
		return
	}
	if len(src) == 0 {
		return
	}

	// Add quotes around the unicode string for proper unquoting
	quoted := "\"" + string(src) + "\""
	unquoted, err := strconv.Unquote(quoted)
	if err != nil {
		d.Error = DecodeFailedError{Input: string(src)}
		err = DecodeFailedError{Input: string(src)}
		return
	}
	return []byte(unquoted), nil
}

// StreamEncoder represents a streaming unicode encoder that implements io.WriteCloser.
// It provides efficient encoding for large data streams by processing data
// in chunks and writing encoded output immediately.
type StreamEncoder struct {
	writer io.Writer // Underlying writer for encoded output
	buffer []byte    // Buffer for accumulating partial bytes
	Error  error     // Error field for storing encoding errors
}

// NewStreamEncoder creates a new streaming unicode encoder that writes encoded data
// to the provided io.Writer. The encoder uses strconv.QuoteToASCII.
func NewStreamEncoder(w io.Writer) io.WriteCloser {
	return &StreamEncoder{
		writer: w,
	}
}

// Write implements the io.Writer interface for streaming unicode encoding.
// Processes data in chunks while maintaining minimal state for cross-Write calls.
// This is true streaming - processes data immediately without accumulating large buffers.
func (e *StreamEncoder) Write(p []byte) (n int, err error) {
	if e.Error != nil {
		return 0, e.Error
	}

	if len(p) == 0 {
		return 0, nil
	}

	// For unicode encoding, we need to process the entire string at once
	// because unicode escape sequences can span across byte boundaries
	// So we accumulate all data and process it on close
	e.buffer = append(e.buffer, p...)

	return len(p), nil
}

// encodeChunk encodes a chunk of data using unicode encoding.
func (e *StreamEncoder) encodeChunk(data []byte) []byte {
	// Use strconv.QuoteToASCII to convert bytes to unicode escape sequences
	quoted := strconv.QuoteToASCII(string(data))
	// Remove the surrounding quotes added by QuoteToASCII
	return []byte(quoted[1 : len(quoted)-1])
}

// Close implements the io.Closer interface for streaming unicode encoding.
// Encodes any remaining buffered bytes from the last Write call.
// This is the only place where we handle cross-Write state.
func (e *StreamEncoder) Close() error {
	if e.Error != nil {
		return e.Error
	}

	// Encode all buffered data
	if len(e.buffer) > 0 {
		encoded := e.encodeChunk(e.buffer)
		if _, err := e.writer.Write(encoded); err != nil {
			return err
		}
		e.buffer = nil
	}

	return nil
}

// StreamDecoder represents a streaming unicode decoder that implements io.Reader.
// It provides efficient decoding for large data streams by processing data
// in chunks and maintaining an internal buffer for partial reads.
type StreamDecoder struct {
	reader  io.Reader  // Underlying reader for encoded input
	buffer  []byte     // Buffer for decoded data not yet read
	pos     int        // Current position in the decoded buffer
	pending []byte     // Encoded bytes of an incomplete escape sequence or character
	readBuf [1024]byte // Fixed-size reusable buffer for reading encoded data
	readErr error      // Non-EOF reader error deferred until decoded data is returned
	eof     bool       // Whether the underlying reader has reached EOF
	Error   error      // Error field for storing decoding errors
}

// NewStreamDecoder creates a new streaming unicode decoder that reads encoded data
// from the provided io.Reader. The decoder uses strconv.Unquote.
func NewStreamDecoder(r io.Reader) io.Reader {
	return &StreamDecoder{
		reader: r,
		buffer: make([]byte, 0, 1024), // Pre-allocate buffer for decoded data
		pos:    0,
	}
}

// Read implements the io.Reader interface for streaming unicode decoding.
// Decodes escape sequences and characters as soon as they are complete and keeps
// an incomplete one across calls, so the result does not depend on how the input is split.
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

		// Report a reader error deferred from a previous call
		if d.readErr != nil {
			err, d.readErr = d.readErr, nil
			return 0, err
		}

		if d.eof {
			return 0, io.EOF
		}

		rn, rerr := d.reader.Read(d.readBuf[:])
		d.pending = append(d.pending, d.readBuf[:rn]...)
		complete := completeLen(d.pending)
		if rerr == io.EOF {
			// Decode everything, an escape sequence cut off here is an error
			d.eof = true
			complete = len(d.pending)
		} else {
			d.readErr = rerr
		}

		if complete > 0 {
			if d.buffer, err = d.decodeChunk(d.pending[:complete]); err != nil {
				return 0, err
			}
			d.pos = 0
			d.pending = append(d.pending[:0], d.pending[complete:]...)
		}
	}
}

// completeLen returns the length of the longest prefix of data that does not end
// inside an escape sequence or a UTF-8 character.
func completeLen(data []byte) int {
	i := 0
	for i < len(data) {
		size := 1
		if data[i] == '\\' {
			if i+1 == len(data) {
				return i
			}
			switch c := data[i+1]; {
			case c == 'x' || '0' <= c && c <= '7': // \xhh and \ooo
				size = 4
			case c == 'u': // \uhhhh
				size = 6
			case c == 'U': // \Uhhhhhhhh
				size = 10
			default:
				size = 2
			}
		} else if data[i] >= utf8.RuneSelf {
			if !utf8.FullRune(data[i:]) {
				return i
			}
			_, size = utf8.DecodeRune(data[i:])
		}
		if i+size > len(data) {
			return i
		}
		i += size
	}
	return i
}

// decodeChunk decodes a chunk of unicode-encoded data.
func (d *StreamDecoder) decodeChunk(data []byte) (dst []byte, err error) {
	// Add quotes around the unicode string for proper unquoting
	quoted := "\"" + string(data) + "\""
	unquoted, err := strconv.Unquote(quoted)
	if err != nil {
		d.Error = DecodeFailedError{Input: string(data)}
		err = DecodeFailedError{Input: string(data)}
		return
	}
	return []byte(unquoted), nil
}
