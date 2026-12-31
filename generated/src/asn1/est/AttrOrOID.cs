namespace Org.BouncyCastle.Asn1.Est;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Attribute = Org.BouncyCastle.Asn1.Pkcs.Attribute;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using IAsn1Choice = Org.BouncyCastle.Asn1.IAsn1Choice;

/// <summary>
/// <code>
///    AttrOrOID ::= CHOICE (oid OBJECT IDENTIFIER, attribute Attribute }
/// </code>
/// </summary>
public partial class AttrOrOid : Asn1Encodable, IAsn1Choice {
	private readonly DerObjectIdentifier oid;

	private readonly Attribute attribute;

	public AttrOrOid(DerObjectIdentifier oid) {
		this.oid = oid;
		attribute = null;
	}

	public AttrOrOid(Attribute attribute) {
		this.oid = null;
		this.attribute = attribute;
	}

	public static AttrOrOid GetInstance(object obj) {
		if (obj is AttrOrOid) {
			return (AttrOrOid)obj;
		}
		if (obj != null) {
			if (obj is Asn1Encodable) {
				Asn1Encodable asn1Prim = ((Asn1Encodable)obj).ToAsn1Object();
				if (asn1Prim is DerObjectIdentifier) {
					return new AttrOrOid(DerObjectIdentifier.GetInstance(asn1Prim));
				}
				if (asn1Prim is Asn1Sequence) {
					return new AttrOrOid(Attribute.GetInstance(asn1Prim));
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

	public virtual bool IsOid {
		get {
			return oid != null;
		}
	}

	public virtual DerObjectIdentifier Oid {
		get {
			return oid;
		}
	}

	public virtual Attribute Attribute {
		get {
			return attribute;
		}
	}

	public override Asn1Object ToAsn1Object() {
		if (oid != null) {
			return oid;
		}
		return attribute.ToAsn1Object();
	}
}
