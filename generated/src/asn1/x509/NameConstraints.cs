namespace Org.BouncyCastle.Asn1.X509;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;
using IBerTags = Org.BouncyCastle.Asn1.IBerTags;

public partial class NameConstraints : Asn1Encodable {
	private GeneralSubtree[] permitted;

	private GeneralSubtree[] excluded;

	public static NameConstraints GetInstance(object obj) {
		if (obj is NameConstraints) {
			return (NameConstraints)obj;
		}
		if (obj != null) {
			return new NameConstraints(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	private NameConstraints(Asn1Sequence seq) {
		Enumeration<object> e = seq.Objects;
		int lastTagNo = -1;
		while (e.HasMoreElements()) {
			Asn1TaggedObject o = Asn1TaggedObject.GetInstance(e.NextElement(), IBerTags.ContextSpecific);
			if (o.TagNo <= lastTagNo) {
				throw new System.ArgumentException("tag [" + o.TagNo + "] repeated or out of order");
			}
			lastTagNo = o.TagNo;
			switch (o.TagNo) {
			case 0:
				permitted = CreateArray(Asn1Sequence.GetInstance(o, false));
				break;
			case 1:
				excluded = CreateArray(Asn1Sequence.GetInstance(o, false));
				break;
			default:
				throw new System.ArgumentException("unknown tag encountered: " + o.TagNo);
			}
		}
	}

	/// <summary>Constructor from a given details.</summary>
	/// <param name="permitted">Permitted subtrees</param>
	/// <param name="excluded">Excludes subtrees</param>
	/// <remarks>permitted and excluded are arrays of GeneralSubtree objects.</remarks>
	public NameConstraints(GeneralSubtree[] permitted, GeneralSubtree[] excluded) {
		this.permitted = CloneSubtree(permitted);
		this.excluded = CloneSubtree(excluded);
	}

	private GeneralSubtree[] CreateArray(Asn1Sequence subtree) {
		// GeneralSubtrees ::= SEQUENCE SIZE (1..MAX) OF GeneralSubtree (RFC 5280 sec. 4.2.1.10)
		if (subtree.Count < 1) {
			throw new System.ArgumentException("Minimum sequence size is 1", "seq");
		}
		GeneralSubtree[] ar = new GeneralSubtree[subtree.Count];
		for (int i = 0; i != ar.Length; i++) {
			ar[i] = GeneralSubtree.GetInstance(subtree.GetObjectAt(i));
		}
		return ar;
	}

	public virtual Asn1Sequence PermittedSubtrees {
		get {
			return permitted == null ? null : new DerSequence(permitted);
		}
	}

	public virtual GeneralSubtree[] PermittedSubtreesArray {
		get {
			return CloneSubtree(permitted);
		}
	}

	public virtual Asn1Sequence ExcludedSubtrees {
		get {
			return excluded == null ? null : new DerSequence(excluded);
		}
	}

	public virtual GeneralSubtree[] ExcludedSubtreesArray {
		get {
			return CloneSubtree(excluded);
		}
	}

	/*
	 * NameConstraints ::= SEQUENCE { permittedSubtrees [0] GeneralSubtrees
	 * OPTIONAL, excludedSubtrees [1] GeneralSubtrees OPTIONAL }
	 */
	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(2);
		if (permitted != null) {
			v.Add(new DerTaggedObject(false, 0, new DerSequence(permitted)));
		}
		if (excluded != null) {
			v.Add(new DerTaggedObject(false, 1, new DerSequence(excluded)));
		}
		return new DerSequence(v);
	}

	private static GeneralSubtree[] CloneSubtree(GeneralSubtree[] subtrees) {
		if (subtrees != null) {
			GeneralSubtree[] rv = new GeneralSubtree[subtrees.Length];
			JavaSystem.Arraycopy(subtrees, 0, rv, 0, rv.Length);
			return rv;
		}
		return null;
	}
}
