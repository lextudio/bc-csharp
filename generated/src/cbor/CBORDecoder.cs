namespace Org.BouncyCastle.Cbor;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using Exceptions = Org.BouncyCastle.Utilities.Exceptions;

/*
 * A decoder for Deterministically Encoded CBOR (RFC 8949, Sections 4.2.1 and 4.2.2),
 * restricted to the profile needed by CBOR-based PKI formats such as C509
 * (draft-ietf-cose-cbor-encoded-cert-21).
 * <p>
 * The decoder is deliberately strict: indefinite-length items, non-shortest-form
 * arguments, floating-point values, simple values other than false, true, null and
 * undefined, malformed UTF-8 in text strings, and maps whose keys are not in bytewise
 * lexicographic order are all rejected with an {@link IOException}. Accepting any of
 * these would allow the same data item to have more than one encoding, which for
 * natively signed structures (where the signature is computed over the CBOR bytes)
 * would make signatures malleable.
 * <p>
 * All read methods honour a <code>throws IOException</code> contract for malformed
 * input; no {@link RuntimeException} escapes for any input byte sequence. Declared
 * lengths are validated against the number of bytes actually remaining before any
 * allocation is made, so a short crafted header cannot drive an over-allocation.
 */
public partial class CborDecoder {
	/*
	 * Hard cap on the nesting depth of arrays, maps and tags. CBOR items nest, and
	 * {@link #readEncodedItem()} descends recursively; without a bound a small input of
	 * repeated array headers would drive the recursion into a StackOverflowError. The
	 * structures defined for C509 nest only a few levels deep, so 64 is generous.
	 */
	private const int MAX_NESTING_DEPTH = 64;

	private readonly byte[] data;

	private readonly int limit;

	private int pos;

	/*
	 * Base constructor.
	 *
	 * @param encoding the encoded CBOR data to read from.
	 */
	public CborDecoder(byte[] encoding) : this(encoding, 0, encoding.Length) {
	}

	/*
	 * Constructor for reading a slice of a larger array.
	 *
	 * @param encoding the array containing the encoded CBOR data.
	 * @param off the offset of the first byte of CBOR data.
	 * @param len the number of bytes of CBOR data.
	 */
	public CborDecoder(byte[] encoding, int off, int len) {
		if (encoding == null) {
			throw new System.ArgumentNullException(null, "'encoding' cannot be null");
		}
		if (off < 0 || len < 0 || off > encoding.Length - len) {
			throw new System.ArgumentException("invalid offset and/or length specified");
		}
		this.data = encoding;
		this.pos = off;
		this.limit = off + len;
	}

	/*
	 * Return true if at least one more data item (or part of one) is available.
	 */
	public virtual bool HasNext() {
		return pos < limit;
	}

	/*
	 * Throw an exception unless all input has been consumed.
	 */
	public virtual void ExpectEnd() {
		if (pos != limit) {
			throw new System.IO.IOException("unexpected trailing data after CBOR item");
		}
	}

	/*
	 * Return the major type (0 to 7) of the next data item without consuming it.
	 */
	public virtual int PeekMajorType() {
		if (pos >= limit) {
			throw new System.IO.IOException("unexpected end of CBOR data");
		}
		return ((sbyte)data[pos] >> 5) & 0x07;
	}

	/*
	 * Return true if the next data item is the simple value null (0xf6).
	 */
	public virtual bool NextIsNull() {
		if (pos >= limit) {
			throw new System.IO.IOException("unexpected end of CBOR data");
		}
		return (data[pos] & 0xFF) == 0xF6;
	}

	/*
	 * Return true if the next data item is the simple value undefined (0xf7).
	 */
	public virtual bool NextIsUndefined() {
		if (pos >= limit) {
			throw new System.IO.IOException("unexpected end of CBOR data");
		}
		return (data[pos] & 0xFF) == 0xF7;
	}

	/*
	 * Read an unsigned integer (major type 0) in the range 0 to 2^63-1. Use
	 * {@link #readUnsignedBigInteger()} for the rest of the CBOR range, up to 2^64-1.
	 *
	 * @throws IOException if the next item is not an unsigned integer in range.
	 */
	public virtual long ReadUnsignedInteger() {
		long arg = ReadArgument(CborType.UNSIGNED_INTEGER);
		if (arg < 0) {
			throw new System.IO.IOException("CBOR unsigned integer outside supported range");
		}
		return arg;
	}

	/*
	 * Read an integer (major type 0 or 1) in the range of a Java long.
	 *
	 * @throws IOException if the next item is not an integer, or is outside the long range.
	 */
	public virtual long ReadInteger() {
		int major = PeekMajorType();
		if (major == CborType.UNSIGNED_INTEGER) {
			return ReadUnsignedInteger();
		}
		if (major == CborType.NEGATIVE_INTEGER) {
			long arg = ReadArgument(CborType.NEGATIVE_INTEGER);
			if (arg < 0) {
				throw new System.IO.IOException("CBOR negative integer outside supported range");
			}
			return ~arg;
		}
		throw new System.IO.IOException("CBOR integer expected, found major type " + major);
	}

	/*
	 * Read an integer (major type 0 or 1) in the range of a Java int.
	 *
	 * @throws IOException if the next item is not an integer, or is outside the int range.
	 */
	public virtual int ReadInt() {
		long value = ReadInteger();
		if (value < Integer.MIN_VALUE || value > Integer.MAX_VALUE) {
			throw new System.IO.IOException("CBOR integer outside supported range");
		}
		return (int)value;
	}

	/*
	 * Read an integer (major type 0 or 1) of any magnitude CBOR supports
	 * (-2^64 to 2^64-1).
	 *
	 * @throws IOException if the next item is not an integer.
	 */
	public virtual BigInteger ReadBigInteger() {
		int major = PeekMajorType();
		if (major == CborType.UNSIGNED_INTEGER) {
			return ReadUnsignedBigInteger();
		}
		if (major == CborType.NEGATIVE_INTEGER) {
			// 'arg' is an unsigned 64-bit argument (RFC 8949, Section 3), so a negative long stands for 2^63 or more
			long arg = ReadArgument(CborType.NEGATIVE_INTEGER);
			// -1 - n is the complement of n, which for an n below 2^63 can be taken in the long
			if (arg >= 0) {
				return BigInteger.ValueOf(~arg);
			}
			// otherwise complement the low 63 bits with the sign bit set, so the ones extend above
			// bit 63, then clear bit 63
			return BigInteger.ValueOf(~arg | Long.MIN_VALUE).ClearBit(63);
		}
		throw new System.IO.IOException("CBOR integer expected, found major type " + major);
	}

	/*
	 * Read an unsigned integer (major type 0) of any magnitude CBOR supports
	 * (0 to 2^64-1).
	 *
	 * @throws IOException if the next item is not an unsigned integer.
	 */
	public virtual BigInteger ReadUnsignedBigInteger() {
		// 'arg' is an unsigned 64-bit argument (RFC 8949, Section 3), so a negative long stands for 2^63 or more
		long arg = ReadArgument(CborType.UNSIGNED_INTEGER);
		// an argument below 2^63 is the value as it stands
		if (arg >= 0) {
			return BigInteger.ValueOf(arg);
		}
		// the low 63 bits, then the top bit as 2^63
		return BigInteger.ValueOf(arg & Long.MAX_VALUE).SetBit(63);
	}

	/*
	 * Read a byte string (major type 2).
	 */
	public virtual byte[] ReadByteString() {
		long len = ReadArgument(CborType.BYTE_STRING);
		int start = CheckAvailable(len, "byte string");
		return Arrays.CopyOfRange(data, start, pos);
	}

	/*
	 * Read a text string (major type 3), validating that it is well-formed UTF-8.
	 */
	public virtual string ReadTextString() {
		long len = ReadArgument(CborType.TEXT_STRING);
		int start = CheckAvailable(len, "text string");
		try {
			return global::Org.BouncyCastle.Utilities.Strings.FromUtf8ByteArray(data, start, pos - start);
		}
		catch (System.Exception e) when (Org.BouncyCastle.Sharpen.Throwables.IsRuntime(e)) {
			// Strings.fromUTF8ByteArray signals malformed UTF-8 with an unchecked exception
			throw Exceptions.IoException("CBOR text string is not well-formed UTF-8", e);
		}
	}

	/*
	 * Read an array header (major type 4), returning the number of elements that follow.
	 * The count is validated against the bytes remaining (every element occupies at
	 * least one byte), so a crafted count cannot drive an oversized allocation in the
	 * caller.
	 */
	public virtual int ReadArrayHeader() {
		long count = ReadArgument(CborType.ARRAY);
		if (count < 0 || count > limit - pos) {
			throw new System.IO.IOException("CBOR array count exceeds remaining data");
		}
		return (int)count;
	}

	/*
	 * Read a map header (major type 5), returning the number of key/value pairs that follow.
	 */
	public virtual int ReadMapHeader() {
		long count = ReadArgument(CborType.MAP);
		if (count < 0 || count > (limit - pos) / 2) {
			throw new System.IO.IOException("CBOR map count exceeds remaining data");
		}
		return (int)count;
	}

	/*
	 * Read a tag (major type 6), returning the tag number. The tag content follows as
	 * the next data item.
	 */
	public virtual long ReadTag() {
		long tag = ReadArgument(CborType.TAG);
		if (tag < 0) {
			throw new System.IO.IOException("CBOR tag number outside supported range");
		}
		return tag;
	}

	/*
	 * Read a boolean simple value (0xf4 or 0xf5).
	 */
	public virtual bool ReadBoolean() {
		int b = ReadSimple("boolean");
		if (b == 20) {
			return false;
		}
		if (b == 21) {
			return true;
		}
		throw new System.IO.IOException("CBOR boolean expected");
	}

	/*
	 * Read the simple value null (0xf6).
	 */
	public virtual void ReadNull() {
		if (ReadSimple("null") != 22) {
			throw new System.IO.IOException("CBOR null expected");
		}
	}

	/*
	 * Read the simple value undefined (0xf7).
	 */
	public virtual void ReadUndefined() {
		if (ReadSimple("undefined") != 23) {
			throw new System.IO.IOException("CBOR undefined expected");
		}
	}

	/*
	 * Read one complete data item, of whatever type, returning its encoding verbatim.
	 * The item is fully validated as it is skipped: all nested items must be
	 * deterministically encoded, nesting is bounded, and map keys must be sorted in
	 * bytewise lexicographic order of their encodings (RFC 8949 Section 4.2.1).
	 */
	public virtual byte[] ReadEncodedItem() {
		int start = pos;
		SkipItem(0);
		return Arrays.CopyOfRange(data, start, pos);
	}

	private void SkipItem(int depth) {
		if (depth > MAX_NESTING_DEPTH) {
			throw new System.IO.IOException("CBOR decoder exceeded maximum nesting depth of " + MAX_NESTING_DEPTH);
		}
		int major = PeekMajorType();
		switch (major) {
		case CborType.UNSIGNED_INTEGER:
		case CborType.NEGATIVE_INTEGER:
			ReadArgument(major);
			break;
		case CborType.BYTE_STRING:
		case CborType.TEXT_STRING:
			{
				long len = ReadArgument(major);
				int start = CheckAvailable(len, major == CborType.BYTE_STRING ? "byte string" : "text string");
				if (major == CborType.TEXT_STRING) {
					try {
						global::Org.BouncyCastle.Utilities.Strings.FromUtf8ByteArray(data, start, pos - start);
					}
					catch (System.Exception e) when (Org.BouncyCastle.Sharpen.Throwables.IsRuntime(e)) {
						throw Exceptions.IoException("CBOR text string is not well-formed UTF-8", e);
					}
				}
				break;
			}
		case CborType.ARRAY:
			{
				int count = ReadArrayHeader();
				for (int i = 0; i != count; i++) {
					SkipItem(depth + 1);
				}
				break;
			}
		case CborType.MAP:
			{
				int count = ReadMapHeader();
				byte[] lastKey = null;
				for (int i = 0; i != count; i++) {
					int keyStart = pos;
					SkipItem(depth + 1);
					byte[] key = Arrays.CopyOfRange(data, keyStart, pos);
					if (lastKey != null && CompareEncodings(lastKey, key) >= 0) {
						throw new System.IO.IOException("CBOR map keys are not in deterministic order");
					}
					lastKey = key;
					SkipItem(depth + 1);
				}
				break;
			}
		case CborType.TAG:
			ReadTag();
			SkipItem(depth + 1);
			break;
		default:
			ReadSimple("simple value");
			break;
		}
	}

	/*
	 * Bytewise lexicographic comparison of two encoded data items, as required for
	 * deterministic map key ordering.
	 */
	private static int CompareEncodings(byte[] a, byte[] b) {
		int len = JavaMath.Min(a.Length, b.Length);
		for (int i = 0; i != len; i++) {
			int av = a[i] & 0xFF;
			int bv = b[i] & 0xFF;
			if (av != bv) {
				return av < bv ? -1 : 1;
			}
		}
		return a.Length - b.Length;
	}

	/*
	 * Read a major type 7 initial byte, returning the simple value (20-23). Floating
	 * point values and all other simple values are rejected: they have no use in the
	 * supported profile, and accepting them would widen the attack surface for no
	 * benefit.
	 */
	private int ReadSimple(string expected) {
		if (pos >= limit) {
			throw new System.IO.IOException("unexpected end of CBOR data");
		}
		int ib = data[pos] & 0xFF;
		int major = ib >> 5;
		int info = ib & 0x1F;
		if (major != CborType.SIMPLE) {
			throw new System.IO.IOException("CBOR " + expected + " expected, found major type " + major);
		}
		if (info < 20 || info > 23) {
			throw new System.IO.IOException("CBOR simple value " + info + " is not supported");
		}
		pos++;
		return info;
	}

	/*
	 * Read the initial byte and argument of a data item of the given major type,
	 * enforcing the deterministic encoding requirements: no indefinite lengths, and
	 * arguments in their shortest form. The returned long holds the full unsigned
	 * 64-bit argument (values above 2^63-1 appear negative).
	 */
	private long ReadArgument(int expectedMajor) {
		if (pos >= limit) {
			throw new System.IO.IOException("unexpected end of CBOR data");
		}
		int ib = data[pos] & 0xFF;
		int major = ib >> 5;
		int info = ib & 0x1F;
		if (major != expectedMajor) {
			throw new System.IO.IOException("CBOR major type " + expectedMajor + " expected, found " + major);
		}
		if (major == CborType.SIMPLE) {
			throw new System.IO.IOException("CBOR argument read on major type 7");
		}
		pos++;
		if (info < 24) {
			return info;
		}
		switch (info) {
		case 24:
			{
				long value = ReadOctets(1);
				if (value < 24) {
					throw new System.IO.IOException("CBOR argument is not in shortest form");
				}
				return value;
			}
		case 25:
			{
				long value = ReadOctets(2);
				if (value < 0x100) {
					throw new System.IO.IOException("CBOR argument is not in shortest form");
				}
				return value;
			}
		case 26:
			{
				long value = ReadOctets(4);
				if (value < 0x10000) {
					throw new System.IO.IOException("CBOR argument is not in shortest form");
				}
				return value;
			}
		case 27:
			{
				long value = ReadOctets(8);
				if (value >= 0 && value < 0x100000000L) {
					throw new System.IO.IOException("CBOR argument is not in shortest form");
				}
				return value;
			}
		case 31:
			throw new System.IO.IOException("indefinite-length CBOR items are not permitted in deterministic encoding");
		default:
			throw new System.IO.IOException("CBOR initial byte with reserved additional information " + info);
		}
	}

	private long ReadOctets(int count) {
		if (count > limit - pos) {
			throw new System.IO.IOException("unexpected end of CBOR data");
		}
		long value = 0;
		for (int i = 0; i != count; i++) {
			value = (value << 8) | (data[pos + i] & 0xFF);
		}
		pos += count;
		return value;
	}

	/*
	 * Check a declared length against the bytes actually remaining, before anything is
	 * allocated from it, and consume it. Returns the start position of the content.
	 */
	private int CheckAvailable(long declaredLength, string type) {
		if (declaredLength < 0 || declaredLength > limit - pos) {
			throw new System.IO.IOException("CBOR " + type + " length exceeds remaining data");
		}
		int start = pos;
		pos += (int)declaredLength;
		return start;
	}
}
