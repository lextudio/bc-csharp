namespace Org.BouncyCastle.Asn1.Cmc;

using Org.BouncyCastle.Sharpen;
using AlgorithmIdentifier = Org.BouncyCastle.Asn1.X509.AlgorithmIdentifier;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1OctetString = Org.BouncyCastle.Asn1.Asn1OctetString;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using DerOctetString = Org.BouncyCastle.Asn1.DerOctetString;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/// <summary>
/// <code>
/// PublishTrustAnchors ::= SEQUENCE {
///     seqNumber      INTEGER,
///     hashAlgorithm  AlgorithmIdentifier,
///     anchorHashes     SEQUENCE OF OCTET STRING
/// }
/// </code>
/// </summary>
public partial class PublishTrustAnchors : Asn1Encodable {
	private readonly DerInteger seqNumber;

	private readonly AlgorithmIdentifier hashAlgorithm;

	private readonly Asn1Sequence anchorHashes;

	public PublishTrustAnchors(BigInteger seqNumber, AlgorithmIdentifier hashAlgorithm, byte[][] anchorHashes) {
		this.seqNumber = new DerInteger(seqNumber);
		this.hashAlgorithm = hashAlgorithm;
		Asn1EncodableVector v = new Asn1EncodableVector(anchorHashes.Length);
		for (int i = 0; i != anchorHashes.Length; i++) {
			v.Add(new DerOctetString(Arrays.Clone(anchorHashes[i])));
		}
		this.anchorHashes = new DerSequence(v);
	}

	private PublishTrustAnchors(Asn1Sequence seq) {
		if (seq.Count != 3) {
			throw new System.ArgumentException("incorrect sequence size");
		}
		this.seqNumber = DerInteger.GetInstance(seq.GetObjectAt(0));
		this.hashAlgorithm = AlgorithmIdentifier.GetInstance(seq.GetObjectAt(1));
		this.anchorHashes = Asn1Sequence.GetInstance(seq.GetObjectAt(2));
	}

	public static PublishTrustAnchors GetInstance(object o) {
		if (o is PublishTrustAnchors) {
			return (PublishTrustAnchors)o;
		}
		if (o != null) {
			return new PublishTrustAnchors(Asn1Sequence.GetInstance(o));
		}
		return null;
	}

	public virtual BigInteger SeqNumber {
		get {
			return seqNumber.Value;
		}
	}

	public virtual AlgorithmIdentifier HashAlgorithm {
		get {
			return hashAlgorithm;
		}
	}

	public virtual byte[][] AnchorHashes {
		get {
			byte[][] hashes = new byte[anchorHashes.Count][];
			for (int i = 0; i != hashes.Length; i++) {
				hashes[i] = Arrays.Clone(Asn1OctetString.GetInstance(anchorHashes.GetObjectAt(i)).GetOctets());
			}
			return hashes;
		}
	}

	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(3);
		v.Add(seqNumber);
		v.Add(hashAlgorithm);
		v.Add(anchorHashes);
		return new DerSequence(v);
	}
}
