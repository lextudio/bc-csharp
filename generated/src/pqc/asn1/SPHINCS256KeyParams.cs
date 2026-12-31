namespace Org.BouncyCastle.Pqc.Asn1;

using Org.BouncyCastle.Sharpen;
using AlgorithmIdentifier = Org.BouncyCastle.Asn1.X509.AlgorithmIdentifier;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

public partial class Sphincs256KeyParams : Asn1Encodable {
	private readonly DerInteger version;

	private readonly AlgorithmIdentifier treeDigest;

	public Sphincs256KeyParams(AlgorithmIdentifier treeDigest) {
		this.version = DerInteger.Zero;
		this.treeDigest = treeDigest;
	}

	private Sphincs256KeyParams(Asn1Sequence sequence) {
		this.version = DerInteger.GetInstance(sequence.GetObjectAt(0));
		this.treeDigest = AlgorithmIdentifier.GetInstance(sequence.GetObjectAt(1));
	}

	public static Sphincs256KeyParams GetInstance(object o) {
		if (o is Sphincs256KeyParams) {
			return (Sphincs256KeyParams)o;
		}
		else if (o != null) {
			return new Sphincs256KeyParams(Asn1Sequence.GetInstance(o));
		}
		return null;
	}

	public virtual AlgorithmIdentifier TreeDigest {
		get {
			return treeDigest;
		}
	}

	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector();
		v.Add(version);
		v.Add(treeDigest);
		return new DerSequence(v);
	}
}
