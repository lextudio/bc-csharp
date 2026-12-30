namespace Org.BouncyCastle.Cbor;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using Strings = Org.BouncyCastle.Utilities.Strings;

/*
 * An encoder producing Deterministically Encoded CBOR (RFC 8949, Sections 4.2.1 and
 * 4.2.2). Integer arguments, lengths and tag numbers are always emitted in their
 * shortest form, and only definite-length items can be produced, so any output of this
 * class is deterministically encoded by construction.
 * <p>
 * The encoder does not enforce map key ordering itself - callers writing maps are
 * responsible for presenting keys in bytewise lexicographic order of their encodings.
 * The structures defined for C509 (draft-ietf-cose-cbor-encoded-cert-21) use no maps.
 */
public partial class CborEncoder {
	private readonly OutputStream @out;

	/*
	 * Base constructor.
	 *
	 * @param out the stream the CBOR encoding is written to.
	 */
	public CborEncoder(OutputStream @out) {
		if (@out == null) {
			throw new System.ArgumentNullException(null, "'out' cannot be null");
		}
		this.@out = @out;
	}

	/*
	 * Write an unsigned integer (major type 0) in the range 0 to 2^63-1. Use
	 * {@link #writeInteger(BigInteger)} for the rest of the CBOR range, up to 2^64-1.
	 *
	 * @param value the value, which must be non-negative; a negative value is rejected, not
	 *            reinterpreted as an unsigned one.
	 */
	public virtual void WriteUnsignedInteger(long value) {
		if (value < 0) {
			throw new System.ArgumentException("'value' cannot be negative");
		}
		WriteArgument(CborType.UNSIGNED_INTEGER, value);
	}

	/*
	 * Write an integer (major type 0 or 1 according to sign).
	 */
	public virtual void WriteInteger(long value) {
		if (value < 0) {
			WriteArgument(CborType.NEGATIVE_INTEGER, ~value);
		}
		else {
			WriteArgument(CborType.UNSIGNED_INTEGER, value);
		}
	}

	/*
	 * Write an integer (major type 0 or 1 according to sign) of any magnitude CBOR
	 * supports (-2^64 to 2^64-1).
	 */
	public virtual void WriteInteger(BigInteger value) {
		BigInteger arg = value;
		int major = CborType.UNSIGNED_INTEGER;
		if (value.Signum() < 0) {
			major = CborType.NEGATIVE_INTEGER;
			arg = value.Not();
		}
		if (arg.BitLength() > 64) {
			throw new System.ArgumentException("'value' outside the range CBOR integers can represent");
		}
		WriteArgument(major, arg.LongValue());
	}

	/*
	 * Write a byte string (major type 2).
	 */
	public virtual void WriteByteString(byte[] bytes) {
		WriteByteString(bytes, 0, bytes.Length);
	}

	/*
	 * Write a byte string (major type 2) from a slice of an array.
	 */
	public virtual void WriteByteString(byte[] bytes, int off, int len) {
		if (off < 0 || len < 0 || off > bytes.Length - len) {
			throw new System.ArgumentException("invalid offset and/or length specified");
		}
		WriteArgument(CborType.BYTE_STRING, len);
		@out.Write(bytes, off, len);
	}

	/*
	 * Write a text string (major type 3), encoded as UTF-8.
	 */
	public virtual void WriteTextString(string text) {
		byte[] utf8 = Strings.ToUtf8ByteArray(text);
		WriteArgument(CborType.TEXT_STRING, utf8.Length);
		@out.Write(utf8);
	}

	/*
	 * Write an array header (major type 4) for an array of the given number of elements.
	 * The elements themselves are written by the following calls.
	 */
	public virtual void WriteArrayHeader(int count) {
		if (count < 0) {
			throw new System.ArgumentException("'count' cannot be negative");
		}
		WriteArgument(CborType.ARRAY, count);
	}

	/*
	 * Write a map header (major type 5) for a map of the given number of key/value
	 * pairs. The keys and values themselves are written by the following calls, and
	 * must be presented in deterministic key order.
	 */
	public virtual void WriteMapHeader(int count) {
		if (count < 0) {
			throw new System.ArgumentException("'count' cannot be negative");
		}
		WriteArgument(CborType.MAP, count);
	}

	/*
	 * Write a tag (major type 6). The tag content is written by the following call.
	 */
	public virtual void WriteTag(long tagNumber) {
		if (tagNumber < 0) {
			throw new System.ArgumentException("'tagNumber' cannot be negative");
		}
		WriteArgument(CborType.TAG, tagNumber);
	}

	/*
	 * Write a boolean simple value (0xf4 or 0xf5).
	 */
	public virtual void WriteBoolean(bool value) {
		@out.Write(value ? 0xF5 : 0xF4);
	}

	/*
	 * Write the simple value null (0xf6).
	 */
	public virtual void WriteNull() {
		@out.Write(0xF6);
	}

	/*
	 * Write the simple value undefined (0xf7).
	 */
	public virtual void WriteUndefined() {
		@out.Write(0xF7);
	}

	/*
	 * Write a complete data item that has already been encoded. The caller is
	 * responsible for the item being deterministically encoded - typically it was
	 * produced by this class or validated by {@link CBORDecoder#readEncodedItem()}.
	 */
	public virtual void WriteEncoded(byte[] encodedItem) {
		@out.Write(encodedItem);
	}

	// 'value' is an unsigned 64-bit argument (RFC 8949, Section 3), so a negative long stands for 2^63 or more
	private void WriteArgument(int major, long value) {
		int mt = major << 5;
		if (value >= 0 && value < 24) {
			@out.Write(mt | (int)value);
		}
		else if (value >= 0 && value < 0x100) {
			@out.Write(mt | 24);
			@out.Write((int)value);
		}
		else if (value >= 0 && value < 0x10000) {
			@out.Write(mt | 25);
			@out.Write((int)(value >>> 8));
			@out.Write((int)value & 0xFF);
		}
		else if (value >= 0 && value < 0x100000000L) {
			@out.Write(mt | 26);
			@out.Write((int)(value >>> 24));
			@out.Write((int)(value >>> 16) & 0xFF);
			@out.Write((int)(value >>> 8) & 0xFF);
			@out.Write((int)value & 0xFF);
		}
		else {
			@out.Write(mt | 27);
			for (int i = 56; i >= 0; i -= 8) {
				@out.Write((int)(value >>> i) & 0xFF);
			}
		}
	}
}
