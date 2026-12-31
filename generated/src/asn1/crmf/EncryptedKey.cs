namespace Org.BouncyCastle.Asn1.Crmf;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;
using EnvelopedData = Org.BouncyCastle.Asn1.Cms.EnvelopedData;
using IAsn1Choice = Org.BouncyCastle.Asn1.IAsn1Choice;

/// <summary>
/// EncryptedKey ::= CHOICE {
///          encryptedValue        EncryptedValue, -- deprecated
///          envelopedData     [0] EnvelopedData }
/// </summary>
public partial class EncryptedKey : Asn1Encodable, IAsn1Choice {
	private EnvelopedData envelopedData;

	private EncryptedValue encryptedValue;

	public static EncryptedKey GetInstance(object o) {
		if (o is EncryptedKey) {
			return (EncryptedKey)o;
		}
		else if (o is Asn1TaggedObject) {
			return new EncryptedKey(EnvelopedData.GetInstance((Asn1TaggedObject)o, false));
		}
		else {
			return new EncryptedKey(EncryptedValue.GetInstance(o));
		}
	}

	public EncryptedKey(EnvelopedData envelopedData) {
		this.envelopedData = envelopedData;
	}

	public EncryptedKey(EncryptedValue encryptedValue) {
		this.encryptedValue = encryptedValue;
	}

	public virtual bool IsEncryptedValue {
		get {
			return encryptedValue != null;
		}
	}

	public virtual Asn1Encodable Value {
		get {
			if (encryptedValue != null) {
				return encryptedValue;
			}
			return envelopedData;
		}
	}

	/// <summary>
	/// <code>
	///    EncryptedKey ::= CHOICE {
	///        encryptedValue        EncryptedValue, -- deprecated
	///        envelopedData     [0] EnvelopedData }
	///        -- The encrypted private key MUST be placed in the envelopedData
	///        -- encryptedContentInfo encryptedContent OCTET STRING.
	/// </code>
	/// </summary>
	public override Asn1Object ToAsn1Object() {
		if (encryptedValue != null) {
			return encryptedValue.ToAsn1Object();
		}
		return new DerTaggedObject(false, 0, envelopedData);
	}
}
