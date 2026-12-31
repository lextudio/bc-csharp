namespace Org.BouncyCastle.Asn1.Pkcs;

using Org.BouncyCastle.Sharpen;
using AlgorithmIdentifier = Org.BouncyCastle.Asn1.X509.AlgorithmIdentifier;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DerNull = Org.BouncyCastle.Asn1.DerNull;
using DerOctetString = Org.BouncyCastle.Asn1.DerOctetString;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;
using IBerTags = Org.BouncyCastle.Asn1.IBerTags;
using IOiwObjectIdentifiers = Org.BouncyCastle.Internal.Asn1.Oiw.IOiwObjectIdentifiers;

public partial class RsaesoaePparams : Asn1Encodable {
	private AlgorithmIdentifier hashAlgorithm;

	private AlgorithmIdentifier maskGenAlgorithm;

	private AlgorithmIdentifier pSourceAlgorithm;

	public static readonly AlgorithmIdentifier DefaultHashAlgorithm = new AlgorithmIdentifier(IOiwObjectIdentifiers.idSHA1, DerNull.Instance);

	public static readonly AlgorithmIdentifier DefaultMaskGenFunction = new AlgorithmIdentifier(IPkcsObjectIdentifiers.IdMgf1, DefaultHashAlgorithm);

	public static readonly AlgorithmIdentifier DefaultPSourceAlgorithm = new AlgorithmIdentifier(IPkcsObjectIdentifiers.IdPSpecified, new DerOctetString(new byte[0]));

	public static RsaesoaePparams GetInstance(object obj) {
		if (obj is RsaesoaePparams) {
			return (RsaesoaePparams)obj;
		}
		else if (obj != null) {
			return new RsaesoaePparams(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	/// <summary>The default version</summary>
	public RsaesoaePparams() {
		hashAlgorithm = DefaultHashAlgorithm;
		maskGenAlgorithm = DefaultMaskGenFunction;
		pSourceAlgorithm = DefaultPSourceAlgorithm;
	}

	public RsaesoaePparams(AlgorithmIdentifier hashAlgorithm, AlgorithmIdentifier maskGenAlgorithm, AlgorithmIdentifier pSourceAlgorithm) {
		this.hashAlgorithm = hashAlgorithm;
		this.maskGenAlgorithm = maskGenAlgorithm;
		this.pSourceAlgorithm = pSourceAlgorithm;
	}

	private RsaesoaePparams(Asn1Sequence seq) {
		hashAlgorithm = DefaultHashAlgorithm;
		maskGenAlgorithm = DefaultMaskGenFunction;
		pSourceAlgorithm = DefaultPSourceAlgorithm;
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
				pSourceAlgorithm = AlgorithmIdentifier.GetInstance(o, true);
				break;
			default:
				throw new System.ArgumentException("unknown tag");
			}
		}
	}

	public virtual AlgorithmIdentifier HashAlgorithm {
		get {
			return hashAlgorithm;
		}
	}

	public virtual AlgorithmIdentifier MaskGenAlgorithm {
		get {
			return maskGenAlgorithm;
		}
	}

	public virtual AlgorithmIdentifier PSourceAlgorithm {
		get {
			return pSourceAlgorithm;
		}
	}

	public virtual RsaesoaePparams WithDefaultPSource() {
		if (DefaultPSourceAlgorithm == pSourceAlgorithm) {
			return this;
		}
		return new RsaesoaePparams(hashAlgorithm, maskGenAlgorithm, DefaultPSourceAlgorithm);
	}

	/// <summary>
	/// <code>
	///  RSAES-OAEP-params ::= SEQUENCE {
	///     hashAlgorithm      [0] OAEP-PSSDigestAlgorithms     DEFAULT sha1,
	///     maskGenAlgorithm   [1] PKCS1MGFAlgorithms  DEFAULT mgf1SHA1,
	///     pSourceAlgorithm   [2] PKCS1PSourceAlgorithms  DEFAULT pSpecifiedEmpty
	///   }
	///
	///   OAEP-PSSDigestAlgorithms    ALGORITHM-IDENTIFIER ::= {
	///     { OID id-sha1 PARAMETERS NULL   }|
	///     { OID id-sha256 PARAMETERS NULL }|
	///     { OID id-sha384 PARAMETERS NULL }|
	///     { OID id-sha512 PARAMETERS NULL },
	///     ...  -- Allows for future expansion --
	///   }
	///   PKCS1MGFAlgorithms    ALGORITHM-IDENTIFIER ::= {
	///     { OID id-mgf1 PARAMETERS OAEP-PSSDigestAlgorithms },
	///    ...  -- Allows for future expansion --
	///   }
	///   PKCS1PSourceAlgorithms    ALGORITHM-IDENTIFIER ::= {
	///     { OID id-pSpecified PARAMETERS OCTET STRING },
	///     ...  -- Allows for future expansion --
	///  }
	/// </code>
	/// </summary>
	/// <returns>the asn1 primitive representing the parameters.</returns>
	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(3);
		if (!hashAlgorithm.Equals(DefaultHashAlgorithm)) {
			v.Add(new DerTaggedObject(true, 0, hashAlgorithm));
		}
		if (!maskGenAlgorithm.Equals(DefaultMaskGenFunction)) {
			v.Add(new DerTaggedObject(true, 1, maskGenAlgorithm));
		}
		if (!pSourceAlgorithm.Equals(DefaultPSourceAlgorithm)) {
			v.Add(new DerTaggedObject(true, 2, pSourceAlgorithm));
		}
		return new DerSequence(v);
	}
}
