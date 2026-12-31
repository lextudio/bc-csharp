namespace Org.BouncyCastle.Asn1.Cmc;

using Org.BouncyCastle.Sharpen;
using AlgorithmIdentifier = Org.BouncyCastle.Asn1.X509.AlgorithmIdentifier;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1OctetString = Org.BouncyCastle.Asn1.Asn1OctetString;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using DerOctetString = Org.BouncyCastle.Asn1.DerOctetString;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using PkiPublicationInfo = Org.BouncyCastle.Asn1.Crmf.PkiPublicationInfo;

/// <summary>
/// <code>
///      CMCPublicationInfo ::= SEQUENCE {
///           hashAlg                      AlgorithmIdentifier,
///           certHashes                   SEQUENCE OF OCTET STRING,
///           pubInfo                      PKIPublicationInfo
/// }
/// </code>
/// </summary>
public partial class CmcPublicationInfo : Asn1Encodable {
	private readonly AlgorithmIdentifier hashAlg;

	private readonly Asn1Sequence certHashes;

	private readonly PkiPublicationInfo pubInfo;

	public CmcPublicationInfo(AlgorithmIdentifier hashAlg, byte[][] anchorHashes, PkiPublicationInfo pubInfo) {
		this.hashAlg = hashAlg;
		Asn1EncodableVector v = new Asn1EncodableVector(anchorHashes.Length);
		for (int i = 0; i != anchorHashes.Length; i++) {
			v.Add(new DerOctetString(Arrays.Clone(anchorHashes[i])));
		}
		this.certHashes = new DerSequence(v);
		this.pubInfo = pubInfo;
	}

	private CmcPublicationInfo(Asn1Sequence seq) {
		if (seq.Count != 3) {
			throw new System.ArgumentException("incorrect sequence size");
		}
		this.hashAlg = AlgorithmIdentifier.GetInstance(seq.GetObjectAt(0));
		this.certHashes = Asn1Sequence.GetInstance(seq.GetObjectAt(1));
		this.pubInfo = PkiPublicationInfo.GetInstance(seq.GetObjectAt(2));
	}

	public static CmcPublicationInfo GetInstance(object o) {
		if (o is CmcPublicationInfo) {
			return (CmcPublicationInfo)o;
		}
		if (o != null) {
			return new CmcPublicationInfo(Asn1Sequence.GetInstance(o));
		}
		return null;
	}

	public virtual AlgorithmIdentifier HashAlg {
		get {
			return hashAlg;
		}
	}

	public virtual byte[][] CertHashes {
		get {
			byte[][] hashes = new byte[certHashes.Count][];
			for (int i = 0; i != hashes.Length; i++) {
				hashes[i] = Arrays.Clone(Asn1OctetString.GetInstance(certHashes.GetObjectAt(i)).Octets);
			}
			return hashes;
		}
	}

	public virtual PkiPublicationInfo PubInfo {
		get {
			return pubInfo;
		}
	}

	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(3);
		v.Add(hashAlg);
		v.Add(certHashes);
		v.Add(pubInfo);
		return new DerSequence(v);
	}
}
