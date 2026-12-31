namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using Exceptions = Org.BouncyCastle.Utilities.Exceptions;
using Properties = Org.BouncyCastle.Utilities.Properties;

public partial class Asn1RelativeOid : Asn1Object {
	internal sealed class Asn1UniversalType_1 : Asn1UniversalType {
		internal Asn1UniversalType_1(System.Type base0_, int base1_) : base(base0_, base1_) {
		}

		internal override Asn1Object FromImplicitPrimitive(DerOctetString octetString) {
			return Asn1RelativeOid.CreatePrimitive(octetString.GetOctets(), false);
		}
	}

	internal static readonly Asn1UniversalType TYPE = new Asn1UniversalType_1(typeof(Asn1RelativeOid), IBerTags.RelativeOid);

	/// <summary>Implementation limit on the length of the contents octets for a Relative OID.</summary>
	/// <remarks>
	/// We adopt the same value used by OpenJDK for Object Identifier. In theory there is no limit on the
	/// length of the contents, or the number of subidentifiers, or the length of individual subidentifiers. In
	/// practice, supporting arbitrary lengths can lead to issues, e.g. denial-of-service attacks when
	/// attempting to convert a parsed value to its (decimal) string form.
	/// </remarks>
	private const int MAX_CONTENTS_LENGTH = 4096;

	private const int MAX_IDENTIFIER_LENGTH = MAX_CONTENTS_LENGTH * 4 - 1;

	public static Asn1RelativeOid FromContents(byte[] contents) {
		if (contents == null) {
			throw new System.ArgumentNullException(null, "'contents' cannot be null");
		}
		return CreatePrimitive(contents, true);
	}

	public static Asn1RelativeOid GetInstance(object obj) {
		if (obj == null || obj is Asn1RelativeOid) {
			return (Asn1RelativeOid)obj;
		}
		if (obj is Asn1Encodable) {
			Asn1Object primitive = ((Asn1Encodable)obj).ToAsn1Object();
			if (primitive is Asn1RelativeOid) {
				return (Asn1RelativeOid)primitive;
			}
		}
		else if (obj is byte[]) {
			byte[] enc = (byte[])obj;
			try {
				return (Asn1RelativeOid)TYPE.FromByteArray(enc);
			}
			catch (System.IO.IOException e) {
				throw Exceptions.IllegalArgumentException("failed to construct relative OID from byte[]", e);
			}
		}
		throw new System.ArgumentException("illegal object in getInstance: " + obj.GetType().GetName());
	}

	public static Asn1RelativeOid GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) {
		return (Asn1RelativeOid)TYPE.GetContextTagged(taggedObject, declaredExplicit);
	}

	public static Asn1RelativeOid GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) {
		return (Asn1RelativeOid)TYPE.GetTagged(taggedObject, declaredExplicit);
	}

	public static Asn1RelativeOid TryFromID(string identifier) {
		if (identifier == null) {
			throw new System.ArgumentNullException(null, "'identifier' cannot be null");
		}
		if (identifier.Length <= MAX_IDENTIFIER_LENGTH && IsValidIdentifier(identifier, 0)) {
			byte[] contents = ParseIdentifier(identifier);
			if (contents.Length <= MAX_CONTENTS_LENGTH) {
				return new Asn1RelativeOid(contents, identifier);
			}
		}
		return null;
	}

	private const long LONG_LIMIT = (Long.MAX_VALUE >> 7) - 0x7F;

	private static readonly ConcurrentMap<DerObjectIdentifier.OidHandle, Asn1RelativeOid> pool = new ConcurrentHashMap<DerObjectIdentifier.OidHandle, Asn1RelativeOid>();

	/// <summary>
	/// The identifier read from empty contents under the "org.bouncycastle.asn1.allow_wrong_oid_enc"
	/// override. Empty contents are not valid, and no valid contents could stand for them, so they are
	/// taken as they are: this is the one instance with empty contents, and it lives outside the pool.
	/// </summary>
	private static readonly Asn1RelativeOid EMPTY = new Asn1RelativeOid(new byte[0], null, "");

	/*
	 * contents is the value, which equals, hashCode and getId work on: valid contents octets, or, for
	 * EMPTY only, empty contents. When the "org.bouncycastle.asn1.allow_wrong_oid_enc" override admitted
	 * an invalid encoding, contents holds what it was read as (see correctedContents), malformedContents
	 * holds the octets as received, and the encoding writes those, so that the input round-trips;
	 * otherwise malformedContents is null and the encoding writes contents.
	 */
	private readonly byte[] contents;

	private readonly byte[] malformedContents;

	private string identifier;

	public Asn1RelativeOid(string identifier) {
		CheckIdentifier(identifier);
		byte[] contents = ParseIdentifier(identifier);
		CheckContentsLength(contents.Length);
		this.contents = contents;
		this.malformedContents = null;
		this.identifier = identifier;
	}

	private Asn1RelativeOid(byte[] contents, string identifier) : this(contents, null, identifier) {
	}

	private Asn1RelativeOid(byte[] contents, byte[] malformedContents, string identifier) {
		this.contents = contents;
		this.malformedContents = malformedContents;
		this.identifier = identifier;
	}

	public virtual Asn1RelativeOid Branch(string branchID) {
		CheckIdentifier(branchID);
		if (this.contents.Length == 0) {
			throw new System.InvalidOperationException("empty identifier has no branches");
		}
		byte[] contents;
		if (branchID.Length <= 2) {
			CheckContentsLength(this.contents.Length + 1);
			int subID = branchID[0] - '0';
			if (branchID.Length == 2) {
				subID *= 10;
				subID += branchID[1] - '0';
			}
			contents = Arrays.Append(this.contents, (byte)subID);
		}
		else {
			byte[] branchContents = ParseIdentifier(branchID);
			CheckContentsLength(this.contents.Length + branchContents.Length);
			contents = Arrays.Concatenate(this.contents, branchContents);
		}
		string rootID = Id;
		string identifier = rootID + "." + branchID;
		return new Asn1RelativeOid(contents, identifier);
	}

	public virtual string Id {
		get {
			lock (this) {
				if (identifier == null) {
					identifier = ParseContents(contents);
				}
				return identifier;
			}
		}
	}

	public override int GetHashCode() {
		return Arrays.HashCode(contents);
	}

	public override string ToString() {
		return Id;
	}

	public override bool Asn1Equals(Asn1Object other) {
		if ((object)this == (object)other) {
			return true;
		}
		if (!(other is Asn1RelativeOid)) {
			return false;
		}
		Asn1RelativeOid that = (Asn1RelativeOid)other;
		return Arrays.AreEqual(this.contents, that.contents);
	}

	internal override int EncodedLength(bool withTag) {
		byte[] encodingContents = malformedContents != null ? malformedContents : contents;
		return Asn1OutputStream.GetLengthOfEncodingDL(withTag, encodingContents.Length);
	}

	internal override void Encode(Asn1OutputStream @out, bool withTag) {
		byte[] encodingContents = malformedContents != null ? malformedContents : contents;
		@out.WriteEncodingDL(withTag, IBerTags.RelativeOid, encodingContents);
	}

	internal override bool EncodeConstructed() {
		return false;
	}

	private static int CheckContentsLength(int contentsLength) {
		if (contentsLength > MAX_CONTENTS_LENGTH) {
			throw new System.ArgumentException("exceeded relative OID contents length limit");
		}
		return contentsLength;
	}

	internal static void CheckIdentifier(string identifier) {
		if (identifier == null) {
			throw new System.ArgumentNullException(null, "'identifier' cannot be null");
		}
		if (identifier.Length > MAX_IDENTIFIER_LENGTH) {
			throw new System.ArgumentException("exceeded relative OID contents length limit");
		}
		if (!IsValidIdentifier(identifier, 0)) {
			throw new System.FormatException("string " + identifier + " not a valid relative OID");
		}
	}

	internal static Asn1RelativeOid CreatePrimitive(DefiniteLengthInputStream defIn, byte[] tmp) {
		int contentsLength = CheckContentsLength(defIn.Remaining);
		bool useTmp = contentsLength <= tmp.Length;
		if (useTmp) {
			defIn.ReadAllIntoByteArray(tmp);
		}
		else {
			tmp = defIn.ToByteArray();
		}
		return CreatePrimitive(tmp, contentsLength, useTmp);
	}

	private static Asn1RelativeOid CreatePrimitive(byte[] contents, bool clone) {
		return CreatePrimitive(contents, CheckContentsLength(contents.Length), clone);
	}

	private static Asn1RelativeOid CreatePrimitive(byte[] contents, int contentsLength, bool clone) {
		//        assert clone || contents.length == contentsLength;
		DerObjectIdentifier.OidHandle hdl = new DerObjectIdentifier.OidHandle(contents, contentsLength);
		Asn1RelativeOid oid = pool.Get(hdl);
		if (oid != null) {
			return oid;
		}
		if (!IsValidContents(contents, contentsLength)) {
			if (!AllowWrongEncoding()) {
				throw new System.ArgumentException("invalid relative OID contents");
			}
			if (contentsLength == 0) {
				return EMPTY;
			}
			byte[] corrected = CorrectedContents(contents, contentsLength);
			byte[] malformed = clone ? Arrays.CopyOfRange(contents, 0, contentsLength) : contents;
			return new Asn1RelativeOid(corrected, malformed, null);
		}
		byte[] newContents = clone ? Arrays.CopyOfRange(contents, 0, contentsLength) : contents;
		return new Asn1RelativeOid(newContents, null);
	}

	/// <summary>
	/// Whether contents octets that fail <c>isValidContents</c> are to be accepted, read as their
	/// <c>corrected contents</c>. Consulted only once the check has failed, so a valid
	/// encoding never pays for the property lookup.
	/// </summary>
	internal static bool AllowWrongEncoding() {
		return Properties.IsOverrideSet("org.bouncycastle.asn1.allow_wrong_oid_enc");
	}

	/// <summary>
	/// The valid contents octets that non-empty contents failing <c>isValidContents</c> are read as: an
	/// unterminated final subidentifier is taken to end with the contents (the continuation bit of the last
	/// octet cleared), and each subidentifier's redundant leading 0x80 octets are dropped. Non-empty
	/// contents fail the check by having a redundant octet or by being unterminated, so the result always
	/// differs from the input. Empty contents, which no valid contents could stand for, are not corrected:
	/// the callers read them as their EMPTY instance instead.
	/// </summary>
	internal static byte[] CorrectedContents(byte[] contents, int contentsLength) {
		byte[] corrected = new byte[contentsLength];
		int count = 0;
		bool subIDStart = true;
		for (int i = 0; i < contentsLength; ++i) {
			int b = contents[i] & 0xFF;
			if (i == contentsLength - 1) {
				b &= 0x7F;
			}
			else if (subIDStart && b == 0x80) {
				continue;
			}
			corrected[count++] = (byte)b;
			subIDStart = (b & 0x80) == 0;
		}
		return count == contentsLength ? corrected : Arrays.CopyOfRange(corrected, 0, count);
	}

	internal static bool IsValidContents(byte[] contents, int contentsLength) {
		if (contentsLength < 1) {
			return false;
		}
		bool subIDStart = true;
		for (int i = 0; i < contentsLength; ++i) {
			if (subIDStart && (contents[i] & 0xFF) == 0x80) {
				return false;
			}
			subIDStart = (contents[i] & 0x80) == 0;
		}
		return subIDStart;
	}

	internal static bool IsValidIdentifier(string identifier, int from) {
		int digitCount = 0;
		int pos = identifier.Length;
		while (--pos >= from) {
			char ch = identifier[pos];
			if (ch == '.') {
				if (0 == digitCount || (digitCount > 1 && identifier[pos + 1] == '0')) {
					return false;
				}
				digitCount = 0;
			}
			else if ('0' <= ch && ch <= '9') {
				++digitCount;
			}
			else {
				return false;
			}
		}
		if (0 == digitCount || (digitCount > 1 && identifier[pos + 1] == '0')) {
			return false;
		}
		return true;
	}

	internal static string ParseContents(byte[] contents) {
		StringBuilder objId = new StringBuilder();
		long value = 0;
		BigInteger bigValue = null;
		bool first = true;
		for (int i = 0; i != contents.Length; i++) {
			int b = contents[i] & 0xff;
			if (value <= LONG_LIMIT) {
				value += b & 0x7F;
				if ((b & 0x80) == 0) {
					if (first) {
						first = false;
					}
					else {
						objId.Append('.');
					}
					objId.Append(value);
					value = 0;
				}
				else {
					value <<= 7;
				}
			}
			else {
				if (bigValue == null) {
					bigValue = BigInteger.ValueOf(value);
				}
				bigValue = bigValue.Or(BigInteger.ValueOf(b & 0x7F));
				if ((b & 0x80) == 0) {
					if (first) {
						first = false;
					}
					else {
						objId.Append('.');
					}
					objId.Append(bigValue);
					bigValue = null;
					value = 0;
				}
				else {
					bigValue = bigValue.ShiftLeft(7);
				}
			}
		}
		return objId.ToString();
	}

	internal static byte[] ParseIdentifier(string identifier) {
		int contentsLimit = (identifier.Length + 1) / 2;
		ByteArrayOutputStream buf = new ByteArrayOutputStream(contentsLimit);
		int i = 0;
		int j = 0;
		while (++j < identifier.Length) {
			if (identifier[j] == '.') {
				WriteField(buf, identifier, i, j);
				i = j + 1;
				j = i;
			}
		}
		WriteField(buf, identifier, i, j);
		return buf.ToByteArray();
	}

	internal static void WriteField(ByteArrayOutputStream buf, string identifier, int from, int to) {
		string token = identifier.SubstringTo(from, to);
		if (token.Length <= 18) {
			WriteField(buf, Long.ParseLong(token));
		}
		else {
			WriteField(buf, new BigInteger(token));
		}
	}

	internal static void WriteField(ByteArrayOutputStream buf, long fieldValue) {
		byte[] result = new byte[9];
		int pos = result.Length - 1;
		result[pos] = (byte)((int)fieldValue & 0x7F);
		while (fieldValue >= (1L << 7)) {
			fieldValue >>= 7;
			result[--pos] = (byte)((int)fieldValue | 0x80);
		}
		buf.Write(result, pos, result.Length - pos);
	}

	internal static void WriteField(ByteArrayOutputStream buf, BigInteger fieldValue) {
		//        assert fieldValue.signum() > 0;
		int byteCount = (fieldValue.BitLength() + 6) / 7;
		byte[] tmp = new byte[byteCount];
		for (int i = byteCount - 1; i >= 0; i--) {
			tmp[i] = (byte)(fieldValue.IntValue() | 0x80);
			fieldValue = fieldValue.ShiftRight(7);
		}
		tmp[byteCount - 1] = unchecked((byte)(tmp[byteCount - 1] & (0x7F)));
		buf.Write(tmp, 0, tmp.Length);
	}
}
