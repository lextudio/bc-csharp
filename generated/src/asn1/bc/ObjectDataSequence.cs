namespace Org.BouncyCastle.Asn1.BC;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/// <summary>
/// <code>
/// ObjectDataSequence ::= SEQUENCE OF ObjectData
/// </code>
/// </summary>
public partial class ObjectDataSequence : Asn1Encodable, global::Org.BouncyCastle.Utilities.IIterable<Asn1Encodable> {
	private readonly Asn1Encodable[] dataSequence;

	public ObjectDataSequence(ObjectData[] dataSequence) {
		this.dataSequence = new Asn1Encodable[dataSequence.Length];
		JavaSystem.Arraycopy(dataSequence, 0, this.dataSequence, 0, dataSequence.Length);
	}

	private ObjectDataSequence(Asn1Sequence seq) {
		dataSequence = new Asn1Encodable[seq.Count];
		for (int i = 0; i != dataSequence.Length; i++) {
			dataSequence[i] = ObjectData.GetInstance(seq.GetObjectAt(i));
		}
	}

	public static ObjectDataSequence GetInstance(object obj) {
		if (obj is ObjectDataSequence) {
			return (ObjectDataSequence)obj;
		}
		else if (obj != null) {
			return new ObjectDataSequence(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	public override Asn1Object ToAsn1Object() {
		return new DerSequence(dataSequence);
	}

	public virtual global::Org.BouncyCastle.Sharpen.Iterator<Asn1Encodable> Iterator() {
		return new Arrays.Iterator<Asn1Encodable>(dataSequence);
	}
}
