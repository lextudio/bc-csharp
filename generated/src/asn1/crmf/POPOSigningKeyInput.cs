namespace Org.BouncyCastle.Asn1.Crmf;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using Asn1Utilities = Org.BouncyCastle.Asn1.Asn1Utilities;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;
using GeneralName = Org.BouncyCastle.Asn1.X509.GeneralName;
using SubjectPublicKeyInfo = Org.BouncyCastle.Asn1.X509.SubjectPublicKeyInfo;

public partial class PopoSigningKeyInput : Asn1Encodable {
	private GeneralName sender;

	private PKMacValue publicKeyMAC;

	private SubjectPublicKeyInfo publicKey;

	private PopoSigningKeyInput(Asn1Sequence seq) {
		if (seq.Count != 2) {
			throw new System.ArgumentException("expected sequence size of 2");
		}
		Asn1Encodable authInfo = (Asn1Encodable)seq.GetObjectAt(0);
		if (authInfo is Asn1TaggedObject) {
			Asn1TaggedObject tagObj = (Asn1TaggedObject)authInfo;
			sender = GeneralName.GetInstance(Asn1Utilities.GetExplicitContextBaseObject(tagObj, 0));
		}
		else {
			publicKeyMAC = PKMacValue.GetInstance(authInfo);
		}
		publicKey = SubjectPublicKeyInfo.GetInstance(seq.GetObjectAt(1));
	}

	/// <summary>Creates a new POPOSigningKeyInput with sender name as authInfo.</summary>
	public PopoSigningKeyInput(GeneralName sender, SubjectPublicKeyInfo spki) {
		this.sender = sender;
		this.publicKey = spki;
	}

	/// <summary>Creates a new POPOSigningKeyInput using password-based MAC.</summary>
	public PopoSigningKeyInput(PKMacValue pkmac, SubjectPublicKeyInfo spki) {
		this.publicKeyMAC = pkmac;
		this.publicKey = spki;
	}

	public static PopoSigningKeyInput GetInstance(object o) {
		if (o is PopoSigningKeyInput) {
			return (PopoSigningKeyInput)o;
		}
		if (o != null) {
			return new PopoSigningKeyInput(Asn1Sequence.GetInstance(o));
		}
		return null;
	}

	/// <summary>Returns the sender field, or null if authInfo is publicKeyMAC</summary>
	public virtual GeneralName Sender {
		get {
			return sender;
		}
	}

	/// <summary>Returns the publicKeyMAC field, or null if authInfo is sender</summary>
	public virtual PKMacValue PublicKeyMac {
		get {
			return publicKeyMAC;
		}
	}

	public virtual SubjectPublicKeyInfo PublicKey {
		get {
			return publicKey;
		}
	}

	/// <summary>
	/// <code>
	/// POPOSigningKeyInput ::= SEQUENCE {
	///        authInfo             CHOICE {
	///                                 sender              [0] GeneralName,
	///                                 -- used only if an authenticated identity has been
	///                                 -- established for the sender (e.g., a DN from a
	///                                 -- previously-issued and currently-valid certificate
	///                                 publicKeyMAC        PKMACValue },
	///                                 -- used if no authenticated GeneralName currently exists for
	///                                 -- the sender; publicKeyMAC contains a password-based MAC
	///                                 -- on the DER-encoded value of publicKey
	///        publicKey           SubjectPublicKeyInfo }  -- from CertTemplate
	/// </code>
	/// </summary>
	/// <returns>a basic ASN.1 object representation.</returns>
	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(2);
		if (sender != null) {
			v.Add(new DerTaggedObject(false, 0, sender));
		}
		else {
			v.Add(publicKeyMAC);
		}
		v.Add(publicKey);
		return new DerSequence(v);
	}
}
