namespace Org.BouncyCastle.Asn1.Crmf;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DerBitString = Org.BouncyCastle.Asn1.DerBitString;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;
using EnvelopedData = Org.BouncyCastle.Asn1.Cms.EnvelopedData;
using IAsn1Choice = Org.BouncyCastle.Asn1.IAsn1Choice;

public partial class PopoPrivKey : Asn1Encodable, IAsn1Choice {
	public const int thisMessage = 0;

	public const int subsequentMessage = 1;

	public const int dhMAC = 2;

	public const int agreeMAC = 3;

	public const int encryptedKey = 4;

	private int tagNo;

	private Asn1Encodable obj;

	private PopoPrivKey(Asn1TaggedObject obj) {
		this.tagNo = obj.TagNo;
		switch (tagNo) {
		case thisMessage:
			this.obj = DerBitString.GetInstance(obj, false);
			break;
		case subsequentMessage:
			this.obj = SubsequentMessage.ValueOf(DerInteger.GetInstance(obj, false).IntValueExact);
			break;
		case dhMAC:
			this.obj = DerBitString.GetInstance(obj, false);
			break;
		case agreeMAC:
			this.obj = PKMacValue.GetInstance(obj, false);
			break;
		case encryptedKey:
			this.obj = EnvelopedData.GetInstance(obj, false);
			break;
		default:
			throw new System.ArgumentException("unknown tag in POPOPrivKey");
		}
	}

	public PopoPrivKey(PKMacValue agreeMac) {
		this.tagNo = agreeMAC;
		this.obj = agreeMac;
	}

	public PopoPrivKey(SubsequentMessage msg) {
		this.tagNo = subsequentMessage;
		this.obj = msg;
	}

	public static PopoPrivKey GetInstance(object obj) {
		if (obj is PopoPrivKey) {
			return (PopoPrivKey)obj;
		}
		if (obj != null) {
			return new PopoPrivKey(Asn1TaggedObject.GetInstance(obj));
		}
		return null;
	}

	public static PopoPrivKey GetInstance(Asn1TaggedObject obj, bool @explicit) {
		return GetInstance(Asn1TaggedObject.GetInstance(obj, true));
	}

	public virtual int Type {
		get {
			return tagNo;
		}
	}

	public virtual Asn1Encodable Value {
		get {
			return obj;
		}
	}

	/// <summary>
	/// <code>
	/// POPOPrivKey ::= CHOICE {
	///        thisMessage       [0] BIT STRING,         -- Deprecated
	///         -- possession is proven in this message (which contains the private
	///         -- key itself (encrypted for the CA))
	///        subsequentMessage [1] SubsequentMessage,
	///         -- possession will be proven in a subsequent message
	///        dhMAC             [2] BIT STRING,         -- Deprecated
	///        agreeMAC          [3] PKMACValue,
	///        encryptedKey      [4] EnvelopedData }
	/// </code>
	/// </summary>
	public override Asn1Object ToAsn1Object() {
		return new DerTaggedObject(false, tagNo, obj);
	}
}
