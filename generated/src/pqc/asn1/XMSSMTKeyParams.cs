namespace Org.BouncyCastle.Pqc.Asn1;

using Org.BouncyCastle.Sharpen;
using AlgorithmIdentifier = Org.BouncyCastle.Asn1.X509.AlgorithmIdentifier;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/// <summary>XMMSMTKeyParams</summary>
/// <remarks>
/// <code>
///     XMMSMTKeyParams ::= SEQUENCE {
///         version INTEGER -- 0
///         height INTEGER
///         layers INTEGER
///         treeDigest AlgorithmIdentifier
/// }
/// </code>
/// </remarks>
public partial class XmssmtKeyParams : Asn1Encodable {
	private readonly DerInteger version;

	private readonly int height;

	private readonly int layers;

	private readonly AlgorithmIdentifier treeDigest;

	public XmssmtKeyParams(int height, int layers, AlgorithmIdentifier treeDigest) {
		this.version = DerInteger.Zero;
		this.height = height;
		this.layers = layers;
		this.treeDigest = treeDigest;
	}

	private XmssmtKeyParams(Asn1Sequence sequence) {
		this.version = DerInteger.GetInstance(sequence.GetObjectAt(0));
		this.height = DerInteger.GetInstance(sequence.GetObjectAt(1)).IntValueExact;
		this.layers = DerInteger.GetInstance(sequence.GetObjectAt(2)).IntValueExact;
		this.treeDigest = AlgorithmIdentifier.GetInstance(sequence.GetObjectAt(3));
	}

	public static XmssmtKeyParams GetInstance(object o) {
		if (o is XmssmtKeyParams) {
			return (XmssmtKeyParams)o;
		}
		else if (o != null) {
			return new XmssmtKeyParams(Asn1Sequence.GetInstance(o));
		}
		return null;
	}

	public virtual int Height {
		get {
			return height;
		}
	}

	public virtual int Layers {
		get {
			return layers;
		}
	}

	public virtual AlgorithmIdentifier TreeDigest {
		get {
			return treeDigest;
		}
	}

	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(4);
		v.Add(version);
		v.Add(DerInteger.ValueOf(height));
		v.Add(DerInteger.ValueOf(layers));
		v.Add(treeDigest);
		return new DerSequence(v);
	}
}
