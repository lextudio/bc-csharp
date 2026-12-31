namespace Org.BouncyCastle.Asn1.Cmc;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using IAsn1Choice = Org.BouncyCastle.Asn1.IAsn1Choice;

/// <summary>
/// <code>
/// BodyPartReference ::= CHOICE {
///    bodyPartID           BodyPartID,
///    bodyPartPath         BodyPartPath
/// }
/// </code>
/// </summary>
public partial class BodyPartReference : Asn1Encodable, IAsn1Choice {
	private readonly BodyPartID bodyPartID;

	private readonly BodyPartPath bodyPartPath;

	public BodyPartReference(BodyPartID bodyPartID) {
		this.bodyPartID = bodyPartID;
		this.bodyPartPath = null;
	}

	public BodyPartReference(BodyPartPath bodyPartPath) {
		this.bodyPartID = null;
		this.bodyPartPath = bodyPartPath;
	}

	public static BodyPartReference GetInstance(object obj) {
		if (obj is BodyPartReference) {
			return (BodyPartReference)obj;
		}
		if (obj != null) {
			if (obj is Asn1Encodable) {
				Asn1Encodable asn1Prim = ((Asn1Encodable)obj).ToAsn1Object();
				if (asn1Prim is DerInteger) {
					return new BodyPartReference(BodyPartID.GetInstance(asn1Prim));
				}
				if (asn1Prim is Asn1Sequence) {
					return new BodyPartReference(BodyPartPath.GetInstance(asn1Prim));
				}
			}
			if (obj is byte[]) {
				try {
					return GetInstance(Asn1Object.FromByteArray((byte[])obj));
				}
				catch (System.IO.IOException e) {
					throw new System.ArgumentException("unknown encoding in getInstance()");
				}
			}
			throw new System.ArgumentException("unknown object in getInstance(): " + obj.GetType().GetName());
		}
		return null;
	}

	public virtual bool IsBodyPartID {
		get {
			return bodyPartID != null;
		}
	}

	public virtual BodyPartID BodyPartID {
		get {
			return bodyPartID;
		}
	}

	public virtual BodyPartPath BodyPartPath {
		get {
			return bodyPartPath;
		}
	}

	public override Asn1Object ToAsn1Object() {
		if (bodyPartID != null) {
			return bodyPartID.ToAsn1Object();
		}
		else {
			return bodyPartPath.ToAsn1Object();
		}
	}
}
