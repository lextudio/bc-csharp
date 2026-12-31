namespace Org.BouncyCastle.Asn1.Crmf;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1utf8String = Org.BouncyCastle.Asn1.Asn1utf8String;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using GeneralName = Org.BouncyCastle.Asn1.X509.GeneralName;
using PrivateKeyInfo = Org.BouncyCastle.Asn1.Pkcs.PrivateKeyInfo;

public partial class EncKeyWithID : Asn1Encodable {
	private readonly PrivateKeyInfo privKeyInfo;

	private readonly Asn1Encodable identifier;

	public static EncKeyWithID GetInstance(object o) {
		if (o is EncKeyWithID) {
			return (EncKeyWithID)o;
		}
		else if (o != null) {
			return new EncKeyWithID(Asn1Sequence.GetInstance(o));
		}
		return null;
	}

	private EncKeyWithID(Asn1Sequence seq) {
		if (seq.Count < 1 || seq.Count > 2) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
		this.privKeyInfo = PrivateKeyInfo.GetInstance(seq.GetObjectAt(0));
		if (seq.Count > 1) {
			if (!(seq.GetObjectAt(1) is Asn1utf8String)) {
				this.identifier = GeneralName.GetInstance(seq.GetObjectAt(1));
			}
			else {
				this.identifier = (Asn1Encodable)seq.GetObjectAt(1);
			}
		}
		else {
			this.identifier = null;
		}
	}

	public EncKeyWithID(PrivateKeyInfo privKeyInfo) {
		this.privKeyInfo = privKeyInfo;
		this.identifier = null;
	}

	public EncKeyWithID(PrivateKeyInfo privKeyInfo, Asn1utf8String str) {
		this.privKeyInfo = privKeyInfo;
		this.identifier = str;
	}

	public EncKeyWithID(PrivateKeyInfo privKeyInfo, GeneralName generalName) {
		this.privKeyInfo = privKeyInfo;
		this.identifier = generalName;
	}

	public virtual PrivateKeyInfo PrivateKey {
		get {
			return privKeyInfo;
		}
	}

	public virtual bool HasIdentifier {
		get {
			return identifier != null;
		}
	}

	public virtual bool IsIdentifierUtf8String {
		get {
			return identifier is Asn1utf8String;
		}
	}

	public virtual Asn1Encodable Identifier {
		get {
			return identifier;
		}
	}

	/// <summary>
	/// <code>
	/// EncKeyWithID ::= SEQUENCE {
	///      privateKey           PrivateKeyInfo,
	///      identifier CHOICE {
	///         string               UTF8String,
	///         generalName          GeneralName
	///     } OPTIONAL
	/// }
	/// </code>
	/// </summary>
	/// <returns>an ASN.1 primitive composition of this EncKeyWithID.</returns>
	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(2);
		v.Add(privKeyInfo);
		if (identifier != null) {
			v.Add(identifier);
		}
		return new DerSequence(v);
	}
}
