namespace Org.BouncyCastle.Asn1.Pkcs;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1Set = Org.BouncyCastle.Asn1.Asn1Set;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using BerSequence = Org.BouncyCastle.Asn1.BerSequence;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;

/// <summary>a PKCS#7 signed data object.</summary>
public partial class SignedData : Asn1Encodable, IPkcsObjectIdentifiers {
	private DerInteger version;

	private Asn1Set digestAlgorithms;

	private global::Org.BouncyCastle.Asn1.Pkcs.ContentInfo contentInfo;

	private Asn1Set certificates;

	private Asn1Set crls;

	private Asn1Set signerInfos;

	public static SignedData GetInstance(object o) {
		if (o is SignedData) {
			return (SignedData)o;
		}
		else if (o != null) {
			return new SignedData(Asn1Sequence.GetInstance(o));
		}
		return null;
	}

	public SignedData(DerInteger _version, Asn1Set _digestAlgorithms, global::Org.BouncyCastle.Asn1.Pkcs.ContentInfo _contentInfo, Asn1Set _certificates, Asn1Set _crls, Asn1Set _signerInfos) {
		version = _version;
		digestAlgorithms = _digestAlgorithms;
		contentInfo = _contentInfo;
		certificates = _certificates;
		crls = _crls;
		signerInfos = _signerInfos;
	}

	public SignedData(Asn1Sequence seq) {
		int count = seq.Count;
		int pos = 0;
		if (count < 3) {
			throw new System.ArgumentException("Bad sequence size: " + count);
		}
		version = DerInteger.GetInstance(seq.GetObjectAt(pos++));
		digestAlgorithms = Asn1Set.GetInstance(seq.GetObjectAt(pos++));
		contentInfo = global::Org.BouncyCastle.Asn1.Pkcs.ContentInfo.GetInstance(seq.GetObjectAt(pos++));
		// certificates [0] and crls [1], each optional, then signerInfos
		if (pos < count) {
			Asn1TaggedObject tag0 = Asn1TaggedObject.GetContextOptional(seq.GetObjectAt(pos), 0);
			if (tag0 != null) {
				pos++;
				certificates = Asn1Set.GetInstance(tag0, false);
			}
		}
		if (pos < count) {
			Asn1TaggedObject tag1 = Asn1TaggedObject.GetContextOptional(seq.GetObjectAt(pos), 1);
			if (tag1 != null) {
				pos++;
				crls = Asn1Set.GetInstance(tag1, false);
			}
		}
		// signerInfos is required, but its absence has always been tolerated; nothing may follow it
		if (pos < count && !(seq.GetObjectAt(pos).ToAsn1Object() is Asn1TaggedObject)) {
			signerInfos = Asn1Set.GetInstance(seq.GetObjectAt(pos++));
		}
		if (pos != count) {
			throw new System.ArgumentException("unexpected element at position " + pos);
		}
	}

	public virtual DerInteger Version {
		get {
			return version;
		}
	}

	public virtual Asn1Set DigestAlgorithms {
		get {
			return digestAlgorithms;
		}
	}

	public virtual global::Org.BouncyCastle.Asn1.Pkcs.ContentInfo ContentInfo {
		get {
			return contentInfo;
		}
	}

	public virtual Asn1Set Certificates {
		get {
			return certificates;
		}
	}

	public virtual Asn1Set Crls {
		get {
			return crls;
		}
	}

	public virtual Asn1Set SignerInfos {
		get {
			return signerInfos;
		}
	}

	/// <summary>Produce an object suitable for an ASN1OutputStream.</summary>
	/// <remarks>
	/// <code>
	///  SignedData ::= SEQUENCE {
	///      version Version,
	///      digestAlgorithms DigestAlgorithmIdentifiers,
	///      contentInfo ContentInfo,
	///      certificates
	///          [0] IMPLICIT ExtendedCertificatesAndCertificates
	///                   OPTIONAL,
	///      crls
	///          [1] IMPLICIT CertificateRevocationLists OPTIONAL,
	///      signerInfos SignerInfos }
	/// </code>
	/// </remarks>
	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(6);
		v.Add(version);
		v.Add(digestAlgorithms);
		v.Add(contentInfo);
		if (certificates != null) {
			v.Add(new DerTaggedObject(false, 0, certificates));
		}
		if (crls != null) {
			v.Add(new DerTaggedObject(false, 1, crls));
		}
		v.Add(signerInfos);
		return new BerSequence(v);
	}
}
