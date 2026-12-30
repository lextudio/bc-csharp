namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Exceptions = Org.BouncyCastle.Utilities.Exceptions;
using Hex = Org.BouncyCastle.Utilities.Encoders.Hex;

/*
 * Abstract base for the ASN.1 OCTET STRING data type
 * <p>
 * This supports BER, and DER forms of the data.
 * </p><p>
 * DER form is always primitive single OCTET STRING, while
 * BER support includes the constructed forms.
 * </p>
 * <p><b>X.690</b></p>
 * <p><b>8: Basic encoding rules</b></p>
 * <p><b>8.7 Encoding of an octetstring value</b></p>
 * <p>
 * <b>8.7.1</b> The encoding of an octetstring value shall be
 * either primitive or constructed at the option of the sender.
 * <blockquote>
 * NOTE &mdash; Where it is necessary to transfer part of an octet string
 * before the entire OCTET STRING is available, the constructed encoding
 * is used.
 * </blockquote>
 * <p>
 * <b>8.7.2</b> The primitive encoding contains zero,
 * one or more contents octets equal in value to the octets
 * in the data value, in the order they appear in the data value,
 * and with the most significant bit of an octet of the data value
 * aligned with the most significant bit of an octet of the contents octets.
 * </p>
 * <p>
 * <b>8.7.3</b> The contents octets for the constructed encoding shall consist
 * of zero, one, or more encodings.
 * </p>
 * <blockquote>
 * NOTE &mdash; Each such encoding includes identifier, length, and contents octets,
 * and may include end-of-contents octets if it is constructed.
 * </blockquote>
 * <p>
 * <b>8.7.3.1</b> To encode an octetstring value in this way,
 * it is segmented. Each segment shall consist of a series of
 * consecutive octets of the value. There shall be no significance
 * placed on the segment boundaries.</p>
 * <blockquote>
 * NOTE &mdash; A segment may be of size zero, i.e. contain no octets.
 * </blockquote>
 * <p>
 * <b>8.7.3.2</b> Each encoding in the contents octets shall represent
 * a segment of the overall octetstring, the encoding arising from
 * a recursive application of this subclause.
 * In this recursive application, each segment is treated as if it were
 * a octetstring value. The encodings of the segments shall appear in the contents
 * octets in the order in which their octets appear in the overall value.
 * </p>
 * <blockquote>
 * NOTE 1 &mdash; As a consequence of this recursion,
 * each encoding in the contents octets may itself
 * be primitive or constructed.
 * However, such encodings will usually be primitive.
 * </blockquote>
 * <blockquote>
 * NOTE 2 &mdash; In particular, the tags in the contents octets are always universal class, number 4.
 * </blockquote>
 * <p><b>9: Canonical encoding rules</b></p>
 * <p><b>9.1 Length forms</b></p>
 * <p>
 * If the encoding is constructed, it shall employ the indefinite-length form.
 * If the encoding is primitive, it shall include the fewest length octets necessary.
 * [Contrast with 8.1.3.2 b).]
 * </p>
 * <p><b>9.2 String encoding forms</b></p>
 * <p>
 * BIT STRING, OCTET STRING,and restricted character string
 * values shall be encoded with a primitive encoding if they would
 * require no more than 1000 contents octets, and as a constructed
 * encoding otherwise. The string fragments contained in
 * the constructed encoding shall be encoded with a primitive encoding.
 * The encoding of each fragment, except possibly
 * the last, shall have 1000 contents octets. (Contrast with 8.21.6.)
 * </p><p>
 * <b>10: Distinguished encoding rules</b>
 * </p><p>
 * <b>10.1 Length forms</b>
 * The definite form of length encoding shall be used,
 * encoded in the minimum number of octets.
 * [Contrast with 8.1.3.2 b).]
 * </p><p>
 * <b>10.2 String encoding forms</b>
 * For BIT STRING, OCTET STRING and restricted character string types,
 * the constructed form of encoding shall not be used.
 * (Contrast with 8.21.6.)
 */
public abstract partial class Asn1OctetString : Asn1Object, Asn1OctetStringParser {
	internal sealed class Asn1UniversalType_1 : Asn1UniversalType {
		internal Asn1UniversalType_1(System.Type base0_, int base1_) : base(base0_, base1_) {
		}

		internal override Asn1Object FromImplicitPrimitive(DerOctetString octetString) {
			return octetString;
		}

		internal override Asn1Object FromImplicitConstructed(Asn1Sequence sequence) {
			return sequence.ToASN1OctetString();
		}
	}

	internal static readonly Asn1UniversalType TYPE = new Asn1UniversalType_1(typeof(Asn1OctetString), IBerTags.OCTET_STRING);

	/*
	 * return an Octet String from a tagged object.
	 *
	 * @param taggedObject the tagged object holding the object we want.
	 * @param declaredExplicit true if the object is meant to be explicitly
	 *              tagged false otherwise.
	 * @throws IllegalArgumentException if the tagged object cannot
	 *              be converted.
	 */
	public static Asn1OctetString GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) {
		return (Asn1OctetString)TYPE.GetContextTagged(taggedObject, declaredExplicit);
	}

	public static Asn1OctetString GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) {
		return (Asn1OctetString)TYPE.GetTagged(taggedObject, declaredExplicit);
	}

	/*
	 * return an Octet String from the given object.
	 *
	 * @param obj the object we want converted.
	 * @throws IllegalArgumentException if the object cannot be converted.
	 */
	public static Asn1OctetString GetInstance(object obj) {
		if (obj == null || obj is Asn1OctetString) {
			return (Asn1OctetString)obj;
		}
		else if (obj is Asn1Encodable) {
			Asn1Object primitive = ((Asn1Encodable)obj).ToAsn1Object();
			if (primitive is Asn1OctetString) {
				return (Asn1OctetString)primitive;
			}
		}
		else if (obj is byte[]) {
			try {
				return (Asn1OctetString)TYPE.FromByteArray((byte[])obj);
			}
			catch (System.IO.IOException e) {
				throw Exceptions.IllegalArgumentException("failed to construct OCTET STRING from byte[]", e);
			}
		}
		throw new System.ArgumentException("illegal object in getInstance: " + obj.GetType().GetName());
	}

	internal static readonly byte[] EMPTY_OCTETS = new byte[0];

	internal byte[] @string;

	/*
	 * Base constructor.
	 *
	 * @param string the octets making up the octet string.
	 */
	public Asn1OctetString(byte[] @string) {
		if (@string == null) {
			throw new System.ArgumentNullException(null, "'string' cannot be null");
		}
		this.@string = @string;
	}

	/*
	 * Return the content of the OCTET STRING as an InputStream.
	 *
	 * @return an InputStream representing the OCTET STRING's content.
	 */
	public virtual System.IO.Stream GetOctetStream() {
		return new ByteArrayInputStream(@string);
	}

	/*
	 * Return the parser associated with this object.
	 *
	 * @return a parser based on this OCTET STRING
	 */
	public virtual Asn1OctetStringParser Parser {
		get {
			return this;
		}
	}

	/*
	 * Return the content of the OCTET STRING as a byte array.
	 *
	 * @return the byte[] representing the OCTET STRING's content.
	 */
	public virtual byte[] GetOctets() {
		return @string;
	}

	public virtual int GetOctetsLength() {
		return GetOctets().Length;
	}

	public override int GetHashCode() {
		return Arrays.HashCode(this.GetOctets());
	}

	public override bool Asn1Equals(Asn1Object o) {
		if (!(o is Asn1OctetString)) {
			return false;
		}
		Asn1OctetString other = (Asn1OctetString)o;
		return Arrays.AreEqual(@string, other.@string);
	}

	public virtual Asn1Object GetLoadedObject() {
		return this.ToAsn1Object();
	}

	internal override Asn1Object ToDERObject() => MakeDer();

	internal Asn1Object MakeDer() {
		return new DerOctetString(@string);
	}

	internal override Asn1Object ToDLObject() => MakeDL();

	internal Asn1Object MakeDL() {
		return new DerOctetString(@string);
	}

	public override string ToString() {
		return "#" + global::Org.BouncyCastle.Utilities.Strings.FromByteArray(Hex.Encode(@string));
	}

	internal static Asn1OctetString CreatePrimitive(byte[] contents) {
		return new DerOctetString(contents);
	}
}
