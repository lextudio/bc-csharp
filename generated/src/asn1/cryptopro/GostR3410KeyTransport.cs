namespace Org.BouncyCastle.Asn1.CryptoPro;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;
using IBerTags = Org.BouncyCastle.Asn1.IBerTags;

/// <summary>
/// <code>
///     GostR3410-KeyTransport ::= SEQUENCE {
///       sessionEncryptedKey   Gost28147-89-EncryptedKey,
///       transportParameters
///          [0] IMPLICIT GostR3410-TransportParameters OPTIONAL
///    }
/// </code>
/// </summary>
public partial class GostR3410KeyTransport : Asn1Encodable {
	private readonly Gost2814789EncryptedKey sessionEncryptedKey;

	private readonly GostR3410TransportParameters transportParameters;

	private GostR3410KeyTransport(Asn1Sequence seq) {
		if (seq.Count != 2) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
		this.sessionEncryptedKey = Gost2814789EncryptedKey.GetInstance(seq.GetObjectAt(0));
		this.transportParameters = GostR3410TransportParameters.GetInstance(Asn1TaggedObject.GetInstance(seq.GetObjectAt(1), IBerTags.ContextSpecific, 0), false);
	}

	public GostR3410KeyTransport(Gost2814789EncryptedKey sessionEncryptedKey, GostR3410TransportParameters transportParameters) {
		this.sessionEncryptedKey = sessionEncryptedKey;
		this.transportParameters = transportParameters;
	}

	public static GostR3410KeyTransport GetInstance(object obj) {
		if (obj is GostR3410KeyTransport) {
			return (GostR3410KeyTransport)obj;
		}
		if (obj != null) {
			return new GostR3410KeyTransport(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	public virtual Gost2814789EncryptedKey SessionEncryptedKey {
		get {
			return sessionEncryptedKey;
		}
	}

	public virtual GostR3410TransportParameters TransportParameters {
		get {
			return transportParameters;
		}
	}

	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(2);
		v.Add(sessionEncryptedKey);
		if (transportParameters != null) {
			v.Add(new DerTaggedObject(false, 0, transportParameters));
		}
		return new DerSequence(v);
	}
}
