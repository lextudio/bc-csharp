namespace Org.BouncyCastle.Asn1.Crmf;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1OctetString = Org.BouncyCastle.Asn1.Asn1OctetString;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DerBoolean = Org.BouncyCastle.Asn1.DerBoolean;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;
using IAsn1Choice = Org.BouncyCastle.Asn1.IAsn1Choice;

public partial class PkiArchiveOptions : Asn1Encodable, IAsn1Choice {
	public const int encryptedPrivKey = 0;

	public const int keyGenParameters = 1;

	public const int archiveRemGenPrivKey = 2;

	private Asn1Encodable value;

	public static PkiArchiveOptions GetInstance(object o) {
		if (o == null || o is PkiArchiveOptions) {
			return (PkiArchiveOptions)o;
		}
		else if (o is Asn1TaggedObject) {
			return new PkiArchiveOptions(Asn1TaggedObject.GetContextInstance(o));
		}
		throw new System.ArgumentException("unknown object: " + o);
	}

	private PkiArchiveOptions(Asn1TaggedObject tagged) {
		switch (tagged.TagNo) {
		case encryptedPrivKey:
			value = EncryptedKey.GetInstance(tagged.ExplicitBaseObject);
			break;
		case keyGenParameters:
			value = Asn1OctetString.GetInstance(tagged, false);
			break;
		case archiveRemGenPrivKey:
			value = DerBoolean.GetInstance(tagged, false);
			break;
		default:
			throw new System.ArgumentException("unknown tag number: " + tagged.TagNo);
		}
	}

	public PkiArchiveOptions(EncryptedKey encKey) {
		this.value = encKey;
	}

	public PkiArchiveOptions(Asn1OctetString keyGenParameters) {
		this.value = keyGenParameters;
	}

	public PkiArchiveOptions(bool archiveRemGenPrivKey) {
		this.value = DerBoolean.GetInstance(archiveRemGenPrivKey);
	}

	public virtual int Type {
		get {
			if (value is EncryptedKey) {
				return encryptedPrivKey;
			}
			if (value is Asn1OctetString) {
				return keyGenParameters;
			}
			return archiveRemGenPrivKey;
		}
	}

	public virtual Asn1Encodable Value {
		get {
			return value;
		}
	}

	/// <summary>
	/// <code>
	///  PKIArchiveOptions ::= CHOICE {
	///      encryptedPrivKey     [0] EncryptedKey,
	///      -- the actual value of the private key
	///      keyGenParameters     [1] KeyGenParameters,
	///      -- parameters which allow the private key to be re-generated
	///      archiveRemGenPrivKey [2] BOOLEAN }
	///      -- set to TRUE if sender wishes receiver to archive the private
	///      -- key of a key pair that the receiver generates in response to
	///      -- this request; set to FALSE if no archival is desired.
	/// </code>
	/// </summary>
	public override Asn1Object ToAsn1Object() {
		if (value is EncryptedKey) {
			return new DerTaggedObject(true, encryptedPrivKey, value);
			// choice
		}
		if (value is Asn1OctetString) {
			return new DerTaggedObject(false, keyGenParameters, value);
		}
		return new DerTaggedObject(false, archiveRemGenPrivKey, value);
	}
}
