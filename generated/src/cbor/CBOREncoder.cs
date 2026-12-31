namespace Org.BouncyCastle.Cbor;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using Strings = Org.BouncyCastle.Utilities.Strings;

/// <summary>
/// An encoder producing Deterministically Encoded CBOR (RFC 8949, Sections 4.2.1 and
/// 4.2.2). Integer arguments, lengths and tag numbers are always emitted in their
/// shortest form, and only definite-length items can be produced, so any output of this
/// class is deterministically encoded by construction.
/// </summary>
/// <remarks>
/// The encoder does not enforce map key ordering itself - callers writing maps are
/// responsible for presenting keys in bytewise lexicographic order of their encodings.
/// The structures defined for C509 (draft-ietf-cose-cbor-encoded-cert-21) use no maps.
/// </remarks>
public partial class CborEncoder {
	private readonly OutputStream @out;

	/// <summary>Base constructor.</summary>
	/// <param name="out">the stream the CBOR encoding is written to.</param>
	public CborEncoder(OutputStream @out) {
		if (@out == null) {
			throw new System.ArgumentNullException(null, "'out' cannot be null");
		}
		this.@out = @out;
	}

	/// <summary>
	/// Write an unsigned integer (major type 0) in the range 0 to 2^63-1. Use
	/// <see cref="CborEncoder.WriteInteger"/> for the rest of the CBOR range, up to 2^64-1.
	/// </summary>
	/// <param name="value">
	/// the value, which must be non-negative; a negative value is rejected, not
	///            reinterpreted as an unsigned one.
	/// </param>
	public virtual void WriteUnsignedInteger(long value) {
		if (value < 0) {
			throw new System.ArgumentException("'value' cannot be negative");
		}
		WriteArgument(CborType.UnsignedInteger, value);
	}

	/// <summary>Write an integer (major type 0 or 1 according to sign).</summary>
	public virtual void WriteInteger(long value) {
		if (value < 0) {
			WriteArgument(CborType.NegativeInteger, ~value);
		}
		else {
			WriteArgument(CborType.UnsignedInteger, value);
		}
	}

	/// <summary>
	/// Write an integer (major type 0 or 1 according to sign) of any magnitude CBOR
	/// supports (-2^64 to 2^64-1).
	/// </summary>
	public virtual void WriteInteger(BigInteger value) {
		BigInteger arg = value;
		int major = CborType.UnsignedInteger;
		if (value.Signum() < 0) {
			major = CborType.NegativeInteger;
			arg = value.Not();
		}
		if (arg.BitLength() > 64) {
			throw new System.ArgumentException("'value' outside the range CBOR integers can represent");
		}
		WriteArgument(major, arg.LongValue());
	}

	/// <summary>Write a byte string (major type 2).</summary>
	public virtual void WriteByteString(byte[] bytes) {
		WriteByteString(bytes, 0, bytes.Length);
	}

	/// <summary>Write a byte string (major type 2) from a slice of an array.</summary>
	public virtual void WriteByteString(byte[] bytes, int off, int len) {
		if (off < 0 || len < 0 || off > bytes.Length - len) {
			throw new System.ArgumentException("invalid offset and/or length specified");
		}
		WriteArgument(CborType.ByteString, len);
		@out.Write(bytes, off, len);
	}

	/// <summary>Write a text string (major type 3), encoded as UTF-8.</summary>
	public virtual void WriteTextString(string text) {
		byte[] utf8 = Strings.ToUtf8ByteArray(text);
		WriteArgument(CborType.TextString, utf8.Length);
		@out.Write(utf8);
	}

	/// <summary>
	/// Write an array header (major type 4) for an array of the given number of elements.
	/// The elements themselves are written by the following calls.
	/// </summary>
	public virtual void WriteArrayHeader(int count) {
		if (count < 0) {
			throw new System.ArgumentException("'count' cannot be negative");
		}
		WriteArgument(CborType.Array, count);
	}

	/// <summary>
	/// Write a map header (major type 5) for a map of the given number of key/value
	/// pairs. The keys and values themselves are written by the following calls, and
	/// must be presented in deterministic key order.
	/// </summary>
	public virtual void WriteMapHeader(int count) {
		if (count < 0) {
			throw new System.ArgumentException("'count' cannot be negative");
		}
		WriteArgument(CborType.Map, count);
	}

	/// <summary>Write a tag (major type 6). The tag content is written by the following call.</summary>
	public virtual void WriteTag(long tagNumber) {
		if (tagNumber < 0) {
			throw new System.ArgumentException("'tagNumber' cannot be negative");
		}
		WriteArgument(CborType.Tag, tagNumber);
	}

	/// <summary>Write a boolean simple value (0xf4 or 0xf5).</summary>
	public virtual void WriteBoolean(bool value) {
		@out.Write(value ? 0xF5 : 0xF4);
	}

	/// <summary>Write the simple value null (0xf6).</summary>
	public virtual void WriteNull() {
		@out.Write(0xF6);
	}

	/// <summary>Write the simple value undefined (0xf7).</summary>
	public virtual void WriteUndefined() {
		@out.Write(0xF7);
	}

	/// <summary>
	/// Write a complete data item that has already been encoded. The caller is
	/// responsible for the item being deterministically encoded - typically it was
	/// produced by this class or validated by <see cref="CborDecoder.ReadEncodedItem"/>.
	/// </summary>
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
