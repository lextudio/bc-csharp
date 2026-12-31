namespace Org.BouncyCastle.Asn1.Pkcs;

using Org.BouncyCastle.Sharpen;
using AlgorithmIdentifier = Org.BouncyCastle.Asn1.X509.AlgorithmIdentifier;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using DerNull = Org.BouncyCastle.Asn1.DerNull;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;
using IBerTags = Org.BouncyCastle.Asn1.IBerTags;
using IOiwObjectIdentifiers = Org.BouncyCastle.Internal.Asn1.Oiw.IOiwObjectIdentifiers;

public partial class RsassapsSparams : Asn1Encodable {
	private AlgorithmIdentifier hashAlgorithm;

	private AlgorithmIdentifier maskGenAlgorithm;

	private DerInteger saltLength;

	private DerInteger trailerField;

	public static readonly AlgorithmIdentifier DEFAULT_HASH_ALGORITHM = new AlgorithmIdentifier(IOiwObjectIdentifiers.idSHA1, DerNull.Instance);

	public static readonly AlgorithmIdentifier DEFAULT_MASK_GEN_FUNCTION = new AlgorithmIdentifier(IPkcsObjectIdentifiers.IdMgf1, DEFAULT_HASH_ALGORITHM);

	public static readonly DerInteger DefaultSaltLength = DerInteger.ValueOf(20);

	public static readonly DerInteger DefaultTrailerField = DerInteger.One;

	public static RsassapsSparams GetInstance(object obj) {
		if (obj is RsassapsSparams) {
			return (RsassapsSparams)obj;
		}
		else if (obj != null) {
			return new RsassapsSparams(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	/// <summary>The default version</summary>
	public RsassapsSparams() {
		hashAlgorithm = DEFAULT_HASH_ALGORITHM;
		maskGenAlgorithm = DEFAULT_MASK_GEN_FUNCTION;
		saltLength = DefaultSaltLength;
		trailerField = DefaultTrailerField;
	}

	public RsassapsSparams(AlgorithmIdentifier hashAlgorithm, AlgorithmIdentifier maskGenAlgorithm, DerInteger saltLength, DerInteger trailerField) {
		this.hashAlgorithm = hashAlgorithm;
		this.maskGenAlgorithm = maskGenAlgorithm;
		this.saltLength = saltLength;
		this.trailerField = trailerField;
	}

	private RsassapsSparams(Asn1Sequence seq) {
		hashAlgorithm = DEFAULT_HASH_ALGORITHM;
		maskGenAlgorithm = DEFAULT_MASK_GEN_FUNCTION;
		saltLength = DefaultSaltLength;
		trailerField = DefaultTrailerField;
		int lastTagNo = -1;
		for (int i = 0; i != seq.Count; i++) {
			Asn1TaggedObject o = Asn1TaggedObject.GetInstance(seq.GetObjectAt(i), IBerTags.ContextSpecific);
			if (o.TagNo <= lastTagNo) {
				throw new System.ArgumentException("tag [" + o.TagNo + "] repeated or out of order");
			}
			lastTagNo = o.TagNo;
			switch (o.TagNo) {
			case 0:
				hashAlgorithm = AlgorithmIdentifier.GetInstance(o, true);
				break;
			case 1:
				maskGenAlgorithm = AlgorithmIdentifier.GetInstance(o, true);
				break;
			case 2:
				saltLength = DerInteger.GetInstance(o, true);
				break;
			case 3:
				trailerField = DerInteger.GetInstance(o, true);
				break;
			default:
				throw new System.ArgumentException("unknown tag");
			}
		}
	}

	public virtual AlgorithmIdentifier GetHashAlgorithm() {
		return hashAlgorithm;
	}

	public virtual AlgorithmIdentifier GetMaskGenAlgorithm() {
		return maskGenAlgorithm;
	}

	public virtual BigInteger SaltLength {
		get {
			return saltLength.Value;
		}
	}

	public virtual BigInteger TrailerField {
		get {
			return trailerField.Value;
		}
	}

	/// <summary>
	/// <code>
	/// RSASSA-PSS-params ::= SEQUENCE {
	///   hashAlgorithm      [0] OAEP-PSSDigestAlgorithms  DEFAULT sha1,
	///    maskGenAlgorithm   [1] PKCS1MGFAlgorithms  DEFAULT mgf1SHA1,
	///    saltLength         [2] INTEGER  DEFAULT 20,
	///    trailerField       [3] TrailerField  DEFAULT trailerFieldBC
	///  }
	///
	/// OAEP-PSSDigestAlgorithms    ALGORITHM-IDENTIFIER ::= {
	///    { OID id-sha1 PARAMETERS NULL   }|
	///    { OID id-sha256 PARAMETERS NULL }|
	///    { OID id-sha384 PARAMETERS NULL }|
	///    { OID id-sha512 PARAMETERS NULL },
	///    ...  -- Allows for future expansion --
	/// }
	///
	/// PKCS1MGFAlgorithms    ALGORITHM-IDENTIFIER ::= {
	///   { OID id-mgf1 PARAMETERS OAEP-PSSDigestAlgorithms },
	///    ...  -- Allows for future expansion --
	/// }
	///
	/// TrailerField ::= INTEGER { trailerFieldBC(1) }
	/// </code>
	/// </summary>
	/// <returns>the asn1 primitive representing the parameters.</returns>
	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(4);
		if (!hashAlgorithm.Equals(DEFAULT_HASH_ALGORITHM)) {
			v.Add(new DerTaggedObject(true, 0, hashAlgorithm));
		}
		if (!maskGenAlgorithm.Equals(DEFAULT_MASK_GEN_FUNCTION)) {
			v.Add(new DerTaggedObject(true, 1, maskGenAlgorithm));
		}
		if (!saltLength.Equals(DefaultSaltLength)) {
			v.Add(new DerTaggedObject(true, 2, saltLength));
		}
		if (!trailerField.Equals(DefaultTrailerField)) {
			v.Add(new DerTaggedObject(true, 3, trailerField));
		}
		return new DerSequence(v);
	}
}
