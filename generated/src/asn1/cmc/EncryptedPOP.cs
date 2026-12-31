namespace Org.BouncyCastle.Asn1.Cmc;

using Org.BouncyCastle.Sharpen;
using AlgorithmIdentifier = Org.BouncyCastle.Asn1.X509.AlgorithmIdentifier;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1OctetString = Org.BouncyCastle.Asn1.Asn1OctetString;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using ContentInfo = Org.BouncyCastle.Asn1.Cms.ContentInfo;
using DerOctetString = Org.BouncyCastle.Asn1.DerOctetString;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/// <summary>
/// <code>
///      id-cmc-encryptedPOP OBJECT IDENTIFIER ::= {id-cmc 9}
///
///      EncryptedPOP ::= SEQUENCE {
///              request       TaggedRequest,
///              cms             ContentInfo,
///              thePOPAlgID     AlgorithmIdentifier,
///              witnessAlgID    AlgorithmIdentifier,
///              witness         OCTET STRING
///      }
/// </code>
/// </summary>
public partial class EncryptedPop : Asn1Encodable {
	private readonly TaggedRequest request;

	private readonly ContentInfo cms;

	private readonly AlgorithmIdentifier thePOPAlgID;

	private readonly AlgorithmIdentifier witnessAlgID;

	private readonly byte[] witness;

	private EncryptedPop(Asn1Sequence seq) {
		if (seq.Count != 5) {
			throw new System.ArgumentException("incorrect sequence size");
		}
		this.request = TaggedRequest.GetInstance(seq.GetObjectAt(0));
		this.cms = ContentInfo.GetInstance(seq.GetObjectAt(1));
		this.thePOPAlgID = AlgorithmIdentifier.GetInstance(seq.GetObjectAt(2));
		this.witnessAlgID = AlgorithmIdentifier.GetInstance(seq.GetObjectAt(3));
		this.witness = Arrays.Clone(Asn1OctetString.GetInstance(seq.GetObjectAt(4)).Octets);
	}

	public EncryptedPop(TaggedRequest request, ContentInfo cms, AlgorithmIdentifier thePOPAlgID, AlgorithmIdentifier witnessAlgID, byte[] witness) {
		this.request = request;
		this.cms = cms;
		this.thePOPAlgID = thePOPAlgID;
		this.witnessAlgID = witnessAlgID;
		this.witness = Arrays.Clone(witness);
	}

	public static EncryptedPop GetInstance(object o) {
		if (o is EncryptedPop) {
			return (EncryptedPop)o;
		}
		if (o != null) {
			return new EncryptedPop(Asn1Sequence.GetInstance(o));
		}
		return null;
	}

	public virtual TaggedRequest Request {
		get {
			return request;
		}
	}

	public virtual ContentInfo Cms {
		get {
			return cms;
		}
	}

	public virtual AlgorithmIdentifier ThePOPAlgID {
		get {
			return thePOPAlgID;
		}
	}

	public virtual AlgorithmIdentifier WitnessAlgID {
		get {
			return witnessAlgID;
		}
	}

	public virtual byte[] Witness {
		get {
			return Arrays.Clone(witness);
		}
	}

	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(5);
		v.Add(request);
		v.Add(cms);
		v.Add(thePOPAlgID);
		v.Add(witnessAlgID);
		v.Add(new DerOctetString(witness));
		return new DerSequence(v);
	}
}
