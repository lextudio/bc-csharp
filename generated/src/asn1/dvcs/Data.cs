namespace Org.BouncyCastle.Asn1.Dvcs;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1OctetString = Org.BouncyCastle.Asn1.Asn1OctetString;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DerOctetString = Org.BouncyCastle.Asn1.DerOctetString;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;
using DigestInfo = Org.BouncyCastle.Asn1.X509.DigestInfo;
using IAsn1Choice = Org.BouncyCastle.Asn1.IAsn1Choice;

/// <summary>
/// <code>
/// Data ::= CHOICE {
///   message           OCTET STRING ,
///   messageImprint    DigestInfo,
///   certs             [0] SEQUENCE SIZE (1..MAX) OF
///                         TargetEtcChain
/// }
/// </code>
/// </summary>
public partial class Data : Asn1Encodable, IAsn1Choice {
	private Asn1OctetString message;

	private DigestInfo messageImprint;

	private Asn1Sequence certs;

	public Data(byte[] messageBytes) {
		this.message = new DerOctetString(messageBytes);
	}

	public Data(Asn1OctetString message) {
		this.message = message;
	}

	public Data(DigestInfo messageImprint) {
		this.messageImprint = messageImprint;
	}

	public Data(TargetEtcChain cert) {
		this.certs = new DerSequence(cert);
	}

	public Data(TargetEtcChain[] certs) {
		this.certs = new DerSequence(certs);
	}

	private Data(Asn1Sequence certs) {
		this.certs = certs;
	}

	public static Data GetInstance(object obj) {
		if (obj is Data) {
			return (Data)obj;
		}
		else if (obj is Asn1OctetString) {
			return new Data((Asn1OctetString)obj);
		}
		else if (obj is Asn1Sequence) {
			return new Data(DigestInfo.GetInstance(obj));
		}
		else if (obj is Asn1TaggedObject) {
			return new Data(Asn1Sequence.GetInstance((Asn1TaggedObject)obj, false));
		}
		throw new System.ArgumentException("Unknown object submitted to getInstance: " + obj.GetType().GetName());
	}

	public static Data GetInstance(Asn1TaggedObject obj, bool @explicit) {
		return GetInstance(obj.ExplicitBaseObject);
	}

	public override Asn1Object ToAsn1Object() {
		if (message != null) {
			return message.ToAsn1Object();
		}
		if (messageImprint != null) {
			return messageImprint.ToAsn1Object();
		}
		else {
			return new DerTaggedObject(false, 0, certs);
		}
	}

	public override string ToString() {
		if (message != null) {
			return "Data {\n" + message + "}\n";
		}
		if (messageImprint != null) {
			return "Data {\n" + messageImprint + "}\n";
		}
		else {
			return "Data {\n" + certs + "}\n";
		}
	}

	public virtual Asn1OctetString Message {
		get {
			return message;
		}
	}

	public virtual DigestInfo MessageImprint {
		get {
			return messageImprint;
		}
	}

	public virtual TargetEtcChain[] Certs {
		get {
			if (certs == null) {
				return null;
			}
			TargetEtcChain[] tmp = new TargetEtcChain[certs.Count];
			for (int i = 0; i != tmp.Length; i++) {
				tmp[i] = TargetEtcChain.GetInstance(certs.GetObjectAt(i));
			}
			return tmp;
		}
	}
}
