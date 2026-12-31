namespace Org.BouncyCastle.Asn1.BC;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;
using IAsn1Choice = Org.BouncyCastle.Asn1.IAsn1Choice;

/// <summary>
/// <code>
/// ObjectStoreIntegrityCheck ::= CHOICE {
///     PbkdMacIntegrityCheck
///     [0] EXPLICIT SignatureCheck
/// }
/// </code>
/// </summary>
public partial class ObjectStoreIntegrityCheck : Asn1Encodable, IAsn1Choice {
	public const int PbkdMacCheck = 0;

	public const int SigCheck = 1;

	private readonly int type;

	private readonly Asn1Encodable integrityCheck;

	public ObjectStoreIntegrityCheck(PbkdMacIntegrityCheck macIntegrityCheck) : this((Asn1Encodable)macIntegrityCheck) {
	}

	public ObjectStoreIntegrityCheck(SignatureCheck signatureCheck) : this(new DerTaggedObject(0, signatureCheck)) {
	}

	private ObjectStoreIntegrityCheck(Asn1Encodable obj) {
		if (obj is Asn1Sequence || obj is PbkdMacIntegrityCheck) {
			this.type = PbkdMacCheck;
			this.integrityCheck = PbkdMacIntegrityCheck.GetInstance(obj);
		}
		else if (obj is Asn1TaggedObject) {
			this.type = SigCheck;
			this.integrityCheck = SignatureCheck.GetInstance(((Asn1TaggedObject)obj).ExplicitBaseObject);
		}
		else {
			throw new System.ArgumentException("Unknown check object in integrity check.");
		}
	}

	public static ObjectStoreIntegrityCheck GetInstance(object o) {
		if (o is ObjectStoreIntegrityCheck) {
			return (ObjectStoreIntegrityCheck)o;
		}
		else if (o is byte[]) {
			try {
				return new ObjectStoreIntegrityCheck(Asn1Object.FromByteArray((byte[])o));
			}
			catch (System.IO.IOException e) {
				throw new System.ArgumentException("Unable to parse integrity check details.");
			}
		}
		else if (o != null) {
			return new ObjectStoreIntegrityCheck((Asn1Encodable)o);
		}
		return null;
	}

	public virtual int GetType() {
		return type;
	}

	public virtual Asn1Encodable IntegrityCheck {
		get {
			return integrityCheck;
		}
	}

	public override Asn1Object ToAsn1Object() {
		if (integrityCheck is SignatureCheck) {
			return new DerTaggedObject(0, integrityCheck);
		}
		return integrityCheck.ToAsn1Object();
	}
}
