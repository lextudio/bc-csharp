namespace Org.BouncyCastle.Pqc.Asn1;

using Org.BouncyCastle.Sharpen;
using AlgorithmIdentifier = Org.BouncyCastle.Asn1.X509.AlgorithmIdentifier;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/// <summary>XMSSKeyParams</summary>
/// <remarks>
/// <code>
///     XMSSKeyParams ::= SEQUENCE {
///     version INTEGER -- 0
///     height INTEGER
///     treeDigest AlgorithmIdentifier
/// }
/// </code>
/// </remarks>
public partial class XmssKeyParams : Asn1Encodable {
	private readonly DerInteger version;

	private readonly int height;

	private readonly AlgorithmIdentifier treeDigest;

	public XmssKeyParams(int height, AlgorithmIdentifier treeDigest) {
		this.version = DerInteger.Zero;
		this.height = height;
		this.treeDigest = treeDigest;
	}

	private XmssKeyParams(Asn1Sequence sequence) {
		this.version = DerInteger.GetInstance(sequence.GetObjectAt(0));
		this.height = DerInteger.GetInstance(sequence.GetObjectAt(1)).IntValueExact;
		this.treeDigest = AlgorithmIdentifier.GetInstance(sequence.GetObjectAt(2));
	}

	public static XmssKeyParams GetInstance(object o) {
		if (o is XmssKeyParams) {
			return (XmssKeyParams)o;
		}
		else if (o != null) {
			return new XmssKeyParams(Asn1Sequence.GetInstance(o));
		}
		return null;
	}

	public virtual int Height {
		get {
			return height;
		}
	}

	public virtual AlgorithmIdentifier TreeDigest {
		get {
			return treeDigest;
		}
	}

	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector();
		v.Add(version);
		v.Add(DerInteger.ValueOf(height));
		v.Add(treeDigest);
		return new DerSequence(v);
	}
}
