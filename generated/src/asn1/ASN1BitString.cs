namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Exceptions = Org.BouncyCastle.Utilities.Exceptions;
using Integers = Org.BouncyCastle.Utilities.Integers;

/// <summary>Base class for BIT STRING objects</summary>
public abstract partial class Asn1BitString : DerStringBase, IAsn1String, IAsn1BitStringParser {
	internal sealed class Asn1UniversalType_1 : Asn1UniversalType {
		internal Asn1UniversalType_1(System.Type base0_, int base1_) : base(base0_, base1_) {
		}

		internal override Asn1Object FromImplicitPrimitive(DerOctetString octetString) {
			return Asn1BitString.CreatePrimitive(octetString.GetOctets());
		}

		internal override Asn1Object FromImplicitConstructed(Asn1Sequence sequence) {
			return sequence.ToASN1BitString();
		}
	}

	internal static readonly Asn1UniversalType TYPE = new Asn1UniversalType_1(typeof(Asn1BitString), IBerTags.BitString);

	public static Asn1BitString GetInstance(object obj) {
		if (obj == null || obj is Asn1BitString) {
			return (Asn1BitString)obj;
		}
		else if (obj is Asn1Encodable) {
			Asn1Object primitive = ((Asn1Encodable)obj).ToAsn1Object();
			if (primitive is Asn1BitString) {
				return (Asn1BitString)primitive;
			}
		}
		else if (obj is byte[]) {
			try {
				return (Asn1BitString)TYPE.FromByteArray((byte[])obj);
			}
			catch (System.IO.IOException e) {
				throw Exceptions.IllegalArgumentException("failed to construct BIT STRING from byte[]", e);
			}
		}
		throw new System.ArgumentException("illegal object in getInstance: " + obj.GetType().GetName());
	}

	public static Asn1BitString GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) {
		return (Asn1BitString)TYPE.GetContextTagged(taggedObject, declaredExplicit);
	}

	public static Asn1BitString GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) {
		return (Asn1BitString)TYPE.GetTagged(taggedObject, declaredExplicit);
	}

	internal static readonly byte[] EMPTY_OCTETS_CONTENTS = new byte[] { 0x00 };

	private static readonly char[] table = new char[] { '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'A', 'B', 'C', 'D', 'E', 'F' };

	/// <param name="bitString">an int containing the BIT STRING</param>
	/// <returns>
	/// the correct number of pad bits for a bit string defined in
	/// a 32 bit constant
	/// </returns>
	/// <remarks>Deprecated. Will be removed</remarks>
	protected static int GetPadBits(int bitString) {
		int val = 0;
		for (int i = 3; i >= 0; i--) {
			//
			// this may look a little odd, but if it isn't done like this pre jdk1.2
			// JVM's break!
			//
			if (i != 0) {
				if ((bitString >> (i * 8)) != 0) {
					val = (bitString >> (i * 8)) & 0xFF;
					break;
				}
			}
			else {
				if (bitString != 0) {
					val = bitString & 0xFF;
					break;
				}
			}
		}
		if (val == 0) {
			return 0;
		}
		int bits = 1;
		while (((val <<= 1) & 0xFF) != 0) {
			bits++;
		}
		return 8 - bits;
	}

	/// <param name="bitString">an int containing the BIT STRING</param>
	/// <returns>
	/// the correct number of bytes for a bit string defined in
	/// a 32 bit constant
	/// </returns>
	/// <remarks>Deprecated. Will be removed</remarks>
	protected static byte[] GetBytes(int bitString) {
		if (bitString == 0) {
			return new byte[0];
		}
		int bytes = 4;
		for (int i = 3; i >= 1; i--) {
			if ((bitString & (0xFF << (i * 8))) != 0) {
				break;
			}
			bytes--;
		}
		byte[] result = new byte[bytes];
		for (int i = 0; i < bytes; i++) {
			result[i] = (byte)((bitString >> (i * 8)) & 0xFF);
		}
		return result;
	}

	internal readonly byte[] contents;

	internal Asn1BitString(byte data, int padBits) {
		if (padBits > 7 || padBits < 0) {
			throw new System.ArgumentException("pad bits cannot be greater than 7 or less than 0");
		}
		this.contents = new byte[] { (byte)padBits, data };
	}

	/// <summary>Base constructor.</summary>
	/// <param name="data">the octets making up the bit string.</param>
	/// <param name="padBits">the number of extra bits at the end of the string.</param>
	internal Asn1BitString(byte[] data, int padBits) {
		if (data == null) {
			throw new System.ArgumentNullException(null, "'data' cannot be null");
		}
		if (padBits > 7 || padBits < 0) {
			throw new System.ArgumentException("pad bits cannot be greater than 7 or less than 0");
		}
		if (data.Length == 0 && padBits != 0) {
			throw new System.ArgumentException("zero length data with non-zero pad bits");
		}
		this.contents = Arrays.Prepend(data, (byte)padBits);
	}

	internal Asn1BitString(int namedBits) {
		if (namedBits == 0) {
			this.contents = EMPTY_OCTETS_CONTENTS;
			return;
		}
		int bits = Integers.BitLength(namedBits);
		int bytes = (bits + 7) / 8;
		//        assert 0 < bytes && bytes <= 4;
		byte[] data = new byte[1 + bytes];
		for (int i = 1; i < bytes; i++) {
			data[i] = (byte)namedBits;
			namedBits >>>= 8;
		}
		//        assert (namedBits & 0xFF) != 0;
		data[bytes] = (byte)namedBits;
		int padBits = Integers.NumberOfTrailingZeros(namedBits);
		//        assert padBits < 8;
		data[0] = (byte)padBits;
		this.contents = data;
	}

	internal Asn1BitString(byte[] contents, bool check) {
		if (check) {
			if (null == contents) {
				throw new System.ArgumentNullException(null, "'contents' cannot be null");
			}
			if (contents.Length < 1) {
				throw new System.ArgumentException("'contents' cannot be empty");
			}
			int padBits = contents[0] & 0xFF;
			if (padBits > 0) {
				if (contents.Length < 2) {
					throw new System.ArgumentException("zero length data with non-zero pad bits");
				}
				if (padBits > 7) {
					throw new System.ArgumentException("pad bits cannot be greater than 7 or less than 0");
				}
			}
		}
		this.contents = contents;
	}

	/// <summary>
	/// Build the contents octets for a BIT STRING holding the DER encoding of 'obj' - the
	/// pad-count octet (zero) followed by the encoding - in a single allocation.
	/// </summary>
	internal static byte[] DerEncodedContents(Asn1Encodable obj) {
		Asn1Object primitive = obj.ToAsn1Object().ToDERObject();
		byte[] contents = new byte[1 + primitive.EncodedLength(true)];
		Asn1BitString.ContentsOutputStream cOut = new Asn1BitString.ContentsOutputStream(contents, 1);
		primitive.EncodeTo(cOut, IAsn1Encoding.Der);
		if (cOut.GetPosition() != contents.Length) {
			throw new System.InvalidOperationException("encoded length did not match actual encoding");
		}
		return contents;
	}

	internal sealed partial class ContentsOutputStream : OutputStream {
		internal readonly byte[] buf;

		internal int pos;

		internal ContentsOutputStream(byte[] buf, int pos) {
			this.buf = buf;
			this.pos = pos;
		}

		public override void Write(int b) {
			buf[pos++] = (byte)b;
		}

		public override void Write(byte[] b, int off, int len) {
			JavaSystem.Arraycopy(b, off, buf, pos, len);
			pos += len;
		}

		internal int GetPosition() {
			return pos;
		}
	}

	public virtual System.IO.Stream GetBitStream() {
		return new ByteArrayInputStream(contents, 1, contents.Length - 1);
	}

	public virtual System.IO.Stream GetOctetStream() {
		int padBits = contents[0] & 0xFF;
		if (0 != padBits) {
			throw new System.IO.IOException("expected octet-aligned bitstring, but found padBits: " + padBits);
		}
		return Org.BouncyCastle.Sharpen.InputStream.From(GetBitStream());
	}

	public virtual IAsn1BitStringParser Parser() {
		return this;
	}

	/// <summary>Return a String representation of this BIT STRING</summary>
	/// <value>a String representation.</value>
	public override string String {
		get {
			byte[] @string;
			try {
				@string = GetEncoded();
			}
			catch (System.IO.IOException e) {
				throw new Asn1ParsingException("Internal error encoding BitString", e);
			}
			StringBuilder buf = new StringBuilder(1 + @string.Length * 2);
			buf.Append('#');
			for (int i = 0; i != @string.Length; i++) {
				byte b = @string[i];
				buf.Append(table[((sbyte)b >>> 4) & 0xf]);
				buf.Append(table[b & 0xf]);
			}
			return buf.ToString();
		}
	}

	/// <returns>the value of the bit string as an int (truncating if necessary)</returns>
	public virtual int IntValue() {
		int value = 0;
		int end = JavaMath.Min(5, contents.Length - 1);
		for (int i = 1; i < end; ++i) {
			value |= (contents[i] & 0xFF) << (8 * (i - 1));
		}
		if (1 <= end && end < 5) {
			int padBits = contents[0] & 0xFF;
			byte der = (byte)((sbyte)contents[end] & (0xFF << padBits));
			value |= (der & 0xFF) << (8 * (end - 1));
		}
		return value;
	}

	/// <summary>
	/// Return the octets contained in this BIT STRING, checking that this BIT STRING really
	/// does represent an octet aligned string. Only use this method when the standard you are
	/// following dictates that the BIT STRING will be octet aligned.
	/// </summary>
	/// <value>a copy of the octet aligned data.</value>
	public virtual byte[] Octets {
		get {
			if (contents[0] != 0) {
				throw new System.InvalidOperationException("attempt to get non-octet aligned data from BIT STRING");
			}
			if (contents.Length == 1) {
				return Asn1OctetString.EMPTY_OCTETS;
			}
			return Arrays.CopyOfRange(contents, 1, contents.Length);
		}
	}

	public virtual byte[] Bytes {
		get {
			if (contents.Length == 1) {
				return Asn1OctetString.EMPTY_OCTETS;
			}
			int padBits = contents[0] & 0xFF;
			byte[] rv = Arrays.CopyOfRange(contents, 1, contents.Length);
			// DER requires pad bits be zero
			rv[rv.Length - 1] &= (byte)(0xFF << padBits);
			return rv;
		}
	}

	public virtual int BytesLength {
		get {
			return contents.Length - 1;
		}
	}

	public virtual bool IsOctetAligned {
		get {
			return PadBits == 0;
		}
	}

	public virtual int PadBits {
		get {
			return contents[0] & 0xFF;
		}
	}

	public override string ToString() {
		return String;
	}

	public override int GetHashCode() {
		if (contents.Length < 2) {
			return 1;
		}
		int padBits = contents[0] & 0xFF;
		int last = contents.Length - 1;
		byte lastOctetDER = (byte)((sbyte)contents[last] & (0xFF << padBits));
		int hc = Arrays.HashCode(contents, 0, last);
		hc *= 257;
		hc ^= (sbyte)lastOctetDER;
		return hc;
	}

	public override bool Asn1Equals(Asn1Object other) {
		if (!(other is Asn1BitString)) {
			return false;
		}
		Asn1BitString that = (Asn1BitString)other;
		byte[] thisContents = this.contents;
		byte[] thatContents = that.contents;
		int length = thisContents.Length;
		if (thatContents.Length != length) {
			return false;
		}
		if (length == 1) {
			return true;
		}
		int last = length - 1;
		for (int i = 0; i < last; ++i) {
			if (thisContents[i] != thatContents[i]) {
				return false;
			}
		}
		int padBits = thisContents[0] & 0xFF;
		byte thisLastOctetDER = (byte)((sbyte)thisContents[last] & (0xFF << padBits));
		byte thatLastOctetDER = (byte)((sbyte)thatContents[last] & (0xFF << padBits));
		return thisLastOctetDER == thatLastOctetDER;
	}

	public virtual Asn1Object GetLoadedObject() {
		return this.ToAsn1Object();
	}

	internal override Asn1Object ToDERObject() {
		return new DerBitString(contents, false);
	}

	internal override Asn1Object ToDLObject() {
		return new DLBitString(contents, false);
	}

	internal static Asn1BitString CreatePrimitive(byte[] contents) {
		int length = contents.Length;
		if (length < 1) {
			throw new System.ArgumentException("truncated BIT STRING detected");
		}
		int padBits = contents[0] & 0xFF;
		if (padBits > 0) {
			if (padBits > 7 || length < 2) {
				throw new System.ArgumentException("invalid pad bits detected");
			}
			byte finalOctet = contents[length - 1];
			if (finalOctet != (byte)((sbyte)finalOctet & (0xFF << padBits))) {
				return new DLBitString(contents, false);
			}
		}
		return new DerBitString(contents, false);
	}
}
