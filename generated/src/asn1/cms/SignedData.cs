namespace Org.BouncyCastle.Asn1.Cms;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1Set = Org.BouncyCastle.Asn1.Asn1Set;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using BerSequence = Org.BouncyCastle.Asn1.BerSequence;
using BerSet = Org.BouncyCastle.Asn1.BerSet;
using BerTaggedObject = Org.BouncyCastle.Asn1.BerTaggedObject;
using DLSequence = Org.BouncyCastle.Asn1.DLSequence;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;

/// <summary><see href="https://tools.ietf.org/html/rfc5652#section-5.1">RFC 5652</see>:</summary>
/// <remarks>
/// <para>
/// A signed data object containing multitude of <see cref="SignerInfo"/>s.
/// <code>
/// SignedData ::= SEQUENCE {
///     version CMSVersion,
///     digestAlgorithms DigestAlgorithmIdentifiers,
///     encapContentInfo EncapsulatedContentInfo,
///     certificates [0] IMPLICIT CertificateSet OPTIONAL,
///     crls [1] IMPLICIT CertificateRevocationLists OPTIONAL,
///     signerInfos SignerInfos
///   }
///
/// DigestAlgorithmIdentifiers ::= SET OF DigestAlgorithmIdentifier
///
/// SignerInfos ::= SET OF SignerInfo
/// </code>
/// </para><para>
/// The version calculation uses following ruleset from RFC 5652 section 5.1:
/// <code>
/// IF ((certificates is present) AND
///    (any certificates with a type of other are present)) OR
///    ((crls is present) AND
///    (any crls with a type of other are present))
/// THEN version MUST be 5
/// ELSE
///    IF (certificates is present) AND
///       (any version 2 attribute certificates are present)
///    THEN version MUST be 4
///    ELSE
///       IF ((certificates is present) AND
///          (any version 1 attribute certificates are present)) OR
///          (any SignerInfo structures are version 3) OR
///          (encapContentInfo eContentType is other than id-data)
///       THEN version MUST be 3
///       ELSE version MUST be 1
/// </code>
/// </para><para></para>
/// </remarks>
public partial class SignedData : Asn1Encodable {
	private readonly DerInteger version;

	private readonly Asn1Set digestAlgorithms;

	private readonly ContentInfo contentInfo;

	private readonly Asn1Set signerInfos;

	private readonly bool digsBer;

	private readonly bool sigsBer;

	private Asn1Set certificates;

	private Asn1Set crls;

	private bool certsBer;

	private bool crlsBer;

	/// <summary>Return a SignedData object from the given object.</summary>
	/// <param name="o">the object we want converted.</param>
	/// <returns>a reference that can be assigned to SignedData (may be null)</returns>
	/// <remarks>
	/// <para>
	/// Accepted inputs:
	/// </para><list type="bullet">
	/// <item><description> null → null
	/// </description></item><item><description> <see cref="SignedData"/> object
	/// </description></item><item><description> <see cref="Asn1Sequence.GetInstance">ASN1Sequence</see> input formats with SignedData structure inside
	/// </description></item></list><para>Throws <c>IllegalArgumentException</c> if the object cannot be converted.</para>
	/// </remarks>
	public static SignedData GetInstance(object o) {
		if (o is SignedData) {
			return (SignedData)o;
		}
		else if (o != null) {
			return new SignedData(Asn1Sequence.GetInstance(o));
		}
		return null;
	}

	public SignedData(Asn1Set digestAlgorithms, ContentInfo contentInfo, Asn1Set certificates, Asn1Set crls, Asn1Set signerInfos) {
		this.version = CalculateVersion(contentInfo.ContentType, certificates, crls, signerInfos);
		this.digestAlgorithms = digestAlgorithms;
		this.contentInfo = contentInfo;
		this.certificates = certificates;
		this.crls = crls;
		this.signerInfos = signerInfos;
		this.digsBer = digestAlgorithms is BerSet;
		this.crlsBer = crls is BerSet;
		this.certsBer = certificates is BerSet;
		this.sigsBer = signerInfos is BerSet;
	}

	/// <summary>
	/// Construct a SignedData with an explicit, caller-supplied version rather than a recomputed
	/// one. This lets a producer pin a specific version for a profile that requires one - for
	/// example Microsoft Authenticode signatures pin version 1 even though their eContentType is
	/// not id-data, which <c>calculateVersion</c> would otherwise map to version 3. The
	/// higher-level entry point is <c>CMSSignedData.asVersion(int)</c>.
	/// </summary>
	public SignedData(DerInteger version, Asn1Set digestAlgorithms, ContentInfo contentInfo, Asn1Set certificates, Asn1Set crls, Asn1Set signerInfos) {
		this.version = version;
		this.digestAlgorithms = digestAlgorithms;
		this.contentInfo = contentInfo;
		this.certificates = certificates;
		this.crls = crls;
		this.signerInfos = signerInfos;
		this.digsBer = digestAlgorithms is BerSet;
		this.crlsBer = crls is BerSet;
		this.certsBer = certificates is BerSet;
		this.sigsBer = signerInfos is BerSet;
	}

	private SignedData(Asn1Sequence seq) {
		if (seq.Count < 4) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
		int count = seq.Count;
		int pos = 0;
		version = DerInteger.GetInstance(seq.GetObjectAt(pos++));
		digestAlgorithms = Asn1Set.GetInstance(seq.GetObjectAt(pos++));
		contentInfo = ContentInfo.GetInstance(seq.GetObjectAt(pos++));
		// certificates [0] and crls [1], each optional, then signerInfos
		if (pos < count) {
			Asn1TaggedObject tag0 = Asn1TaggedObject.GetContextOptional(seq.GetObjectAt(pos), 0);
			if (tag0 != null) {
				pos++;
				certsBer = tag0 is BerTaggedObject;
				certificates = Asn1Set.GetInstance(tag0, false);
			}
		}
		if (pos < count) {
			Asn1TaggedObject tag1 = Asn1TaggedObject.GetContextOptional(seq.GetObjectAt(pos), 1);
			if (tag1 != null) {
				pos++;
				crlsBer = tag1 is BerTaggedObject;
				crls = Asn1Set.GetInstance(tag1, false);
			}
		}
		if (pos >= count) {
			throw new System.ArgumentException("signerInfos not set");
		}
		Asn1Object sigInfs = seq.GetObjectAt(pos++).ToAsn1Object();
		if (!(sigInfs is Asn1Set)) {
			throw new System.ArgumentException("SET expected, not encountered");
		}
		if (pos != count) {
			throw new System.ArgumentException("unexpected element at position " + pos);
		}
		signerInfos = (Asn1Set)sigInfs;
		digsBer = digestAlgorithms is BerSet;
		sigsBer = signerInfos is BerSet;
	}

	private DerInteger CalculateVersion(DerObjectIdentifier contentOid, Asn1Set certs, Asn1Set crls, Asn1Set signerInfs) {
		bool otherCert = false;
		bool otherCrl = false;
		bool attrCertV1Found = false;
		bool attrCertV2Found = false;
		if (certs != null) {
			for (Enumeration<object> en = certs.GetObjects(); en.HasMoreElements(); ) {
				object obj = en.NextElement();
				if (obj is Asn1TaggedObject) {
					Asn1TaggedObject tagged = Asn1TaggedObject.GetInstance(obj);
					if (tagged.TagNo == 1) {
						attrCertV1Found = true;
					}
					else if (tagged.TagNo == 2) {
						attrCertV2Found = true;
					}
					else if (tagged.TagNo == 3) {
						otherCert = true;
					}
				}
			}
		}
		if (otherCert) {
			return DerInteger.Five;
		}
		if (crls != null) {
			for (Enumeration<object> en = crls.GetObjects(); en.HasMoreElements(); ) {
				object obj = en.NextElement();
				if (obj is Asn1TaggedObject) {
					otherCrl = true;
				}
			}
		}
		if (otherCrl) {
			return DerInteger.Five;
		}
		if (attrCertV2Found) {
			return DerInteger.Four;
		}
		if (attrCertV1Found) {
			return DerInteger.Three;
		}
		if (CheckForVersion3(signerInfs)) {
			return DerInteger.Three;
		}
		if (!ICmsObjectIdentifiers.Data.Equals(contentOid)) {
			return DerInteger.Three;
		}
		return DerInteger.One;
	}

	private bool CheckForVersion3(Asn1Set signerInfs) {
		for (Enumeration<object> e = signerInfs.GetObjects(); e.HasMoreElements(); ) {
			SignerInfo s = SignerInfo.GetInstance(e.NextElement());
			if (s.Version.HasValue(3)) {
				return true;
			}
		}
		return false;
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

	public virtual ContentInfo EncapContentInfo {
		get {
			return contentInfo;
		}
	}

	public virtual Asn1Set Certificates {
		get {
			return certificates;
		}
	}

	public virtual Asn1Set CRLs {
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
	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(6);
		v.Add(version);
		v.Add(digestAlgorithms);
		v.Add(contentInfo);
		if (certificates != null) {
			if (certsBer) {
				v.Add(new BerTaggedObject(false, 0, certificates));
			}
			else {
				v.Add(new DerTaggedObject(false, 0, certificates));
			}
		}
		if (crls != null) {
			if (crlsBer) {
				v.Add(new BerTaggedObject(false, 1, crls));
			}
			else {
				v.Add(new DerTaggedObject(false, 1, crls));
			}
		}
		v.Add(signerInfos);
		if (!contentInfo.IsDefiniteLength || digsBer || sigsBer || crlsBer || certsBer) {
			return new BerSequence(v);
		}
		else {
			return new DLSequence(v);
		}
	}
}
