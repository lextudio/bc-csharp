namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using Exceptions = Org.BouncyCastle.Utilities.Exceptions;

/// <summary>Class representing the ASN.1 OBJECT IDENTIFIER type.</summary>
public partial class DerObjectIdentifier : Asn1Object {
	internal sealed class Asn1UniversalType_1 : Asn1UniversalType {
		internal Asn1UniversalType_1(System.Type base0_, int base1_) : base(base0_, base1_) {
		}

		internal override Asn1Object FromImplicitPrimitive(DerOctetString octetString) {
			return DerObjectIdentifier.CreatePrimitive(octetString.GetOctets(), false);
		}
	}

	internal static readonly Asn1UniversalType TYPE = new Asn1UniversalType_1(typeof(DerObjectIdentifier), IBerTags.ObjectIdentifier);

	/// <summary>Implementation limit on the length of the contents octets for an Object Identifier.</summary>
	/// <remarks>
	/// We adopt the same value used by OpenJDK. In theory there is no limit on the length of the contents, or
	/// the number of subidentifiers, or the length of individual subidentifiers. In practice, supporting
	/// arbitrary lengths can lead to issues, e.g. denial-of-service attacks when attempting to convert a
	/// parsed value to its (decimal) string form.
	/// </remarks>
	private const int MAX_CONTENTS_LENGTH = 4096;

	private const int MAX_IDENTIFIER_LENGTH = MAX_CONTENTS_LENGTH * 4 + 1;

	public static DerObjectIdentifier FromContents(byte[] contents) {
		if (contents == null) {
			throw new System.ArgumentNullException(null, "'contents' cannot be null");
		}
		return CreatePrimitive(contents, true);
	}

	/// <summary>Return an OID from the passed in object</summary>
	/// <param name="obj">an ASN1ObjectIdentifier or an object that can be converted into one.</param>
	/// <returns>an ASN1ObjectIdentifier instance, or null.</returns>
	/// <remarks>Throws <c>IllegalArgumentException</c> if the object cannot be converted.</remarks>
	public static DerObjectIdentifier GetInstance(object obj) {
		if (obj == null || obj is DerObjectIdentifier) {
			return (DerObjectIdentifier)obj;
		}
		else if (obj is Asn1Encodable) {
			Asn1Object primitive = ((Asn1Encodable)obj).ToAsn1Object();
			if (primitive is DerObjectIdentifier) {
				return (DerObjectIdentifier)primitive;
			}
		}
		else if (obj is byte[]) {
			try {
				return (DerObjectIdentifier)TYPE.FromByteArray((byte[])obj);
			}
			catch (System.IO.IOException e) {
				throw Exceptions.IllegalArgumentException("failed to construct object identifier from byte[]", e);
			}
		}
		throw new System.ArgumentException("illegal object in getInstance: " + obj.GetType().GetName());
	}

	/// <summary>Return an OBJECT IDENTIFIER from a tagged object.</summary>
	/// <param name="taggedObject">the tagged object holding the object we want</param>
	/// <param name="declaredExplicit">
	/// true if the object is meant to be explicitly
	///                 tagged false otherwise.
	/// </param>
	/// <returns>an ASN1ObjectIdentifier instance, or null.</returns>
	/// <remarks>
	/// Throws <c>IllegalArgumentException</c> if the tagged object cannot
	/// be converted.
	/// </remarks>
	public static DerObjectIdentifier GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) {
		/*
		 * TODO[asn1] This block here is for backward compatibility, but should eventually be removed.
		 *
		 * - see https://github.com/bcgit/bc-java/issues/1015
		 */
		if (!declaredExplicit && !taggedObject.IsParsed() && taggedObject.HasContextTag()) {
			Asn1Object @base = taggedObject.BaseObject.ToAsn1Object();
			if (!(@base is DerObjectIdentifier)) {
				return FromContents(Asn1OctetString.GetInstance(@base).GetOctets());
			}
		}
		return (DerObjectIdentifier)TYPE.GetContextTagged(taggedObject, declaredExplicit);
	}

	public static DerObjectIdentifier GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) {
		return (DerObjectIdentifier)TYPE.GetTagged(taggedObject, declaredExplicit);
	}

	public static DerObjectIdentifier TryFromID(string identifier) {
		if (identifier == null) {
			throw new System.ArgumentNullException(null, "'identifier' cannot be null");
		}
		if (identifier.Length <= MAX_IDENTIFIER_LENGTH && IsValidIdentifier(identifier)) {
			byte[] contents = ParseIdentifier(identifier);
			if (contents.Length <= MAX_CONTENTS_LENGTH) {
				return new DerObjectIdentifier(contents, identifier);
			}
		}
		return null;
	}

	private const long LONG_LIMIT = (Long.MAX_VALUE >> 7) - 0x7F;

	private static readonly ConcurrentMap<DerObjectIdentifier.OidHandle, DerObjectIdentifier> pool = new ConcurrentHashMap<DerObjectIdentifier.OidHandle, DerObjectIdentifier>();

	/// <summary>
	/// The identifier read from empty contents under the "org.bouncycastle.asn1.allow_wrong_oid_enc"
	/// override. Empty contents are not valid, and no valid contents could stand for them, so they are
	/// taken as they are: this is the one instance with empty contents, and it lives outside the pool.
	/// </summary>
	private static readonly DerObjectIdentifier EMPTY = new DerObjectIdentifier(new byte[0], null, "");

	/*
	 * contents is the value, which equals, hashCode, getId, on and branch work on: valid contents octets,
	 * or, for EMPTY only, empty contents. When the "org.bouncycastle.asn1.allow_wrong_oid_enc" override
	 * admitted an invalid encoding, contents holds what it was read as (see
	 * ASN1RelativeOID.correctedContents), malformedContents holds the octets as received, and the encoding
	 * writes those, so that the input round-trips; otherwise malformedContents is null and the encoding
	 * writes contents. The pool only ever holds instances without malformedContents, and never EMPTY.
	 */
	private readonly byte[] contents;

	private readonly byte[] malformedContents;

	private string identifier;

	/// <summary>Create an OID based on the passed in String.</summary>
	/// <param name="identifier">a string representation of an OID.</param>
	public DerObjectIdentifier(string identifier) {
		CheckIdentifier(identifier);
		byte[] contents = ParseIdentifier(identifier);
		CheckContentsLength(contents.Length);
		this.contents = contents;
		this.malformedContents = null;
		this.identifier = identifier;
	}

	private DerObjectIdentifier(byte[] contents, string identifier) : this(contents, null, identifier) {
	}

	private DerObjectIdentifier(byte[] contents, byte[] malformedContents, string identifier) {
		this.contents = contents;
		this.malformedContents = malformedContents;
		this.identifier = identifier;
	}

	/// <summary>Return an OID that creates a branch under the current one.</summary>
	/// <param name="branchID">node numbers for the new branch.</param>
	/// <returns>the OID for the new created branch.</returns>
	public virtual DerObjectIdentifier Branch(string branchID) {
		Asn1RelativeOid.CheckIdentifier(branchID);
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
			byte[] branchContents = Asn1RelativeOid.ParseIdentifier(branchID);
			CheckContentsLength(this.contents.Length + branchContents.Length);
			contents = Arrays.Concatenate(this.contents, branchContents);
		}
		string rootID = Id;
		string identifier = rootID + "." + branchID;
		return new DerObjectIdentifier(contents, identifier);
	}

	/// <summary>Return the OID as a string.</summary>
	/// <returns>the string representation of the OID carried by this object.</returns>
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

	/// <summary>Return true if this oid is an extension of the passed in branch - stem.</summary>
	/// <param name="stem">the arc or branch that is a possible parent.</param>
	/// <returns>true if the branch is on the passed in stem, false otherwise.</returns>
	public virtual bool On(DerObjectIdentifier stem) {
		byte[] contents = this.contents;
		byte[] stemContents = stem.contents;
		int stemLength = stemContents.Length;
		// The empty identifier (read only under allow_wrong_oid_enc) is on nothing's path, and nothing is on its.
		return stemLength > 0 && contents.Length > stemLength && Arrays.AreEqual(contents, 0, stemLength, stemContents, 0, stemLength);
	}

	internal override bool EncodeConstructed() {
		return false;
	}

	internal override int EncodedLength(bool withTag) {
		byte[] encodingContents = malformedContents != null ? malformedContents : contents;
		return Asn1OutputStream.GetLengthOfEncodingDL(withTag, encodingContents.Length);
	}

	internal override void Encode(Asn1OutputStream @out, bool withTag) {
		byte[] encodingContents = malformedContents != null ? malformedContents : contents;
		@out.WriteEncodingDL(withTag, IBerTags.ObjectIdentifier, encodingContents);
	}

	public override int GetHashCode() {
		return Arrays.HashCode(contents);
	}

	public override bool Asn1Equals(Asn1Object other) {
		if ((object)this == (object)other) {
			return true;
		}
		if (!(other is DerObjectIdentifier)) {
			return false;
		}
		DerObjectIdentifier that = (DerObjectIdentifier)other;
		return Arrays.AreEqual(this.contents, that.contents);
	}

	public override string ToString() {
		return Id;
	}

	private static int CheckContentsLength(int contentsLength) {
		if (contentsLength > MAX_CONTENTS_LENGTH) {
			throw new System.ArgumentException("exceeded OID contents length limit");
		}
		return contentsLength;
	}

	internal static void CheckIdentifier(string identifier) {
		if (identifier == null) {
			throw new System.ArgumentNullException(null, "'identifier' cannot be null");
		}
		if (identifier.Length > MAX_IDENTIFIER_LENGTH) {
			throw new System.ArgumentException("exceeded OID contents length limit");
		}
		if (!IsValidIdentifier(identifier)) {
			throw new System.FormatException("string " + identifier + " not a valid OID");
		}
	}

	internal static DerObjectIdentifier CreatePrimitive(DefiniteLengthInputStream defIn, byte[] tmp) {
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

	private static DerObjectIdentifier CreatePrimitive(byte[] contents, bool clone) {
		return CreatePrimitive(contents, CheckContentsLength(contents.Length), clone);
	}

	private static DerObjectIdentifier CreatePrimitive(byte[] contents, int contentsLength, bool clone) {
		//        assert clone || contents.length == contentsLength;
		DerObjectIdentifier.OidHandle hdl = new DerObjectIdentifier.OidHandle(contents, contentsLength);
		DerObjectIdentifier oid = pool.Get(hdl);
		if (oid != null) {
			return oid;
		}
		if (!Asn1RelativeOid.IsValidContents(contents, contentsLength)) {
			if (!Asn1RelativeOid.AllowWrongEncoding()) {
				throw new System.ArgumentException("invalid OID contents");
			}
			if (contentsLength == 0) {
				return EMPTY;
			}
			byte[] corrected = Asn1RelativeOid.CorrectedContents(contents, contentsLength);
			byte[] malformed = clone ? Arrays.CopyOfRange(contents, 0, contentsLength) : contents;
			return new DerObjectIdentifier(corrected, malformed, null);
		}
		byte[] newContents = clone ? Arrays.CopyOfRange(contents, 0, contentsLength) : contents;
		return new DerObjectIdentifier(newContents, null);
	}

	private static bool IsValidIdentifier(string identifier) {
		if (identifier.Length < 3 || identifier[1] != '.') {
			return false;
		}
		char first = identifier[0];
		if (first < '0' || first > '2') {
			return false;
		}
		if (!Asn1RelativeOid.IsValidIdentifier(identifier, 2)) {
			return false;
		}
		if (first == '2') {
			return true;
		}
		if (identifier.Length == 3 || identifier[3] == '.') {
			return true;
		}
		if (identifier.Length == 4 || identifier[4] == '.') {
			return identifier[2] < '4';
		}
		return false;
	}

	private static string ParseContents(byte[] contents) {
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
						if (value < 40) {
							objId.Append('0');
						}
						else if (value < 80) {
							objId.Append('1');
							value -= 40;
						}
						else {
							objId.Append('2');
							value -= 80;
						}
						first = false;
					}
					objId.Append('.');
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
						objId.Append('2');
						bigValue = bigValue.Subtract(BigInteger.ValueOf(80));
						first = false;
					}
					objId.Append('.');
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

	private static byte[] ParseIdentifier(string identifier) {
		int contentsLimit = identifier.Length / 2;
		ByteArrayOutputStream buf = new ByteArrayOutputStream(contentsLimit);
		int extra = (int)(identifier[0] - '0') * 40;
		int i = 2;
		int j = 2;
		while (++j < identifier.Length) {
			if (identifier[j] == '.') {
				WriteField(buf, identifier, i, j, extra);
				extra = 0;
				i = j + 1;
				j = i;
			}
		}
		WriteField(buf, identifier, i, j, extra);
		return buf.ToByteArray();
	}

	internal static void WriteField(ByteArrayOutputStream buf, string identifier, int from, int to, int extra) {
		string token = identifier.SubstringTo(from, to);
		if (token.Length <= 18) {
			long fieldValue = Long.ParseLong(token) + extra;
			Asn1RelativeOid.WriteField(buf, fieldValue);
		}
		else {
			BigInteger fieldValue = (new BigInteger(token)).Add(BigInteger.ValueOf(extra));
			Asn1RelativeOid.WriteField(buf, fieldValue);
		}
	}

	/// <summary>
	/// Intern will return a reference to a pooled version of this object, unless it
	/// is not present in which case intern will add it.
	/// </summary>
	/// <returns>a reference to the identifier in the pool.</returns>
	/// <remarks>
	/// <para>
	/// The pool is also used by the ASN.1 parsers to limit the number of duplicated OID
	/// objects in circulation.
	/// </para>
	/// <para>
	/// The pool holds valid encodings only. An identifier parsed from an invalid encoding under the
	/// "org.bouncycastle.asn1.allow_wrong_oid_enc" override is pooled, and returned, as the identifier it
	/// was read as: an equal identifier with the valid encoding, and so never this one. The result does not
	/// carry the encoding as received, so an identifier that is to be re-encoded as it came should not be
	/// interned. The identifier read from empty contents is a single instance already, and is returned as
	/// it is.
	/// </para>
	/// </remarks>
	public virtual DerObjectIdentifier Intern() {
		if (contents.Length == 0) {
			return EMPTY;
		}
		DerObjectIdentifier valid = malformedContents == null ? this : new DerObjectIdentifier(contents, identifier);
		DerObjectIdentifier.OidHandle hdl = new DerObjectIdentifier.OidHandle(contents, contents.Length);
		DerObjectIdentifier oid = pool.Get(hdl);
		if (oid == null) {
			lock (pool) {
				if (!pool.ContainsKey(hdl)) {
					pool.Put(hdl, valid);
					return valid;
				}
				else {
					return pool.Get(hdl);
				}
			}
		}
		return oid;
	}

	internal partial class OidHandle {
		internal readonly byte[] contents;

		internal readonly int contentsLength;

		internal readonly int key;

		internal OidHandle(byte[] contents, int contentsLength) {
			this.contents = contents;
			this.contentsLength = contentsLength;
			this.key = Arrays.HashCode(contents, 0, contentsLength);
		}

		public override int GetHashCode() {
			return key;
		}

		public override bool Equals(object o) {
			if (o is DerObjectIdentifier.OidHandle) {
				DerObjectIdentifier.OidHandle that = (DerObjectIdentifier.OidHandle)o;
				return Arrays.AreEqual(this.contents, 0, this.contentsLength, that.contents, 0, that.contentsLength);
			}
			return false;
		}
	}
}
