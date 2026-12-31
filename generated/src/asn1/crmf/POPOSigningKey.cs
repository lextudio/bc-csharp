namespace Org.BouncyCastle.Asn1.Crmf;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using Asn1Utilities = Org.BouncyCastle.Asn1.Asn1Utilities;
using DerBitString = Org.BouncyCastle.Asn1.DerBitString;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;
using IBerTags = Org.BouncyCastle.Asn1.IBerTags;

public partial class PopoSigningKey : Asn1Encodable {
	private PopoSigningKeyInput poposkInput;

	private global::Org.BouncyCastle.Asn1.X509.AlgorithmIdentifier algorithmIdentifier;

	private DerBitString signature;

	private PopoSigningKey(Asn1Sequence seq) {
		int index = 0;
		if (seq.GetObjectAt(index) is Asn1TaggedObject) {
			Asn1TaggedObject tagObj = (Asn1TaggedObject)seq.GetObjectAt(index++);
			poposkInput = PopoSigningKeyInput.GetInstance(Asn1Utilities.GetContextBaseUniversal(tagObj, 0, false, IBerTags.Sequence));
		}
		algorithmIdentifier = global::Org.BouncyCastle.Asn1.X509.AlgorithmIdentifier.GetInstance(seq.GetObjectAt(index++));
		signature = DerBitString.GetInstance(seq.GetObjectAt(index++));
		if (signature.PadBits != 0) {
			throw new System.ArgumentException("signature BIT STRING not octet aligned");
		}
		if (index != seq.Count) {
			throw new System.ArgumentException("unexpected element at position " + index);
		}
	}

	/// <summary>Creates a new Proof of Possession object for a signing key.</summary>
	/// <param name="poposkIn">
	/// the POPOSigningKeyInput structure, or null if the
	///                  CertTemplate includes both subject and publicKey values.
	/// </param>
	/// <param name="aid">the AlgorithmIdentifier used to sign the proof of possession.</param>
	/// <param name="signature">
	/// a signature over the DER-encoded value of poposkIn,
	///                  or the DER-encoded value of certReq if poposkIn is null.
	/// </param>
	public PopoSigningKey(PopoSigningKeyInput poposkIn, global::Org.BouncyCastle.Asn1.X509.AlgorithmIdentifier aid, DerBitString signature) {
		this.poposkInput = poposkIn;
		this.algorithmIdentifier = aid;
		this.signature = signature;
	}

	public static PopoSigningKey GetInstance(object o) {
		if (o is PopoSigningKey) {
			return (PopoSigningKey)o;
		}
		if (o != null) {
			return new PopoSigningKey(Asn1Sequence.GetInstance(o));
		}
		return null;
	}

	public static PopoSigningKey GetInstance(Asn1TaggedObject obj, bool @explicit) {
		return GetInstance(Asn1Sequence.GetInstance(obj, @explicit));
	}

	public virtual PopoSigningKeyInput PoposkInput {
		get {
			return poposkInput;
		}
	}

	public virtual global::Org.BouncyCastle.Asn1.X509.AlgorithmIdentifier AlgorithmIdentifier {
		get {
			return algorithmIdentifier;
		}
	}

	public virtual DerBitString Signature {
		get {
			return signature;
		}
	}

	/// <summary>
	/// <code>
	/// POPOSigningKey ::= SEQUENCE {
	///                      poposkInput           [0] POPOSigningKeyInput OPTIONAL,
	///                      algorithmIdentifier   AlgorithmIdentifier,
	///                      signature             BIT STRING }
	///  -- The signature (using "algorithmIdentifier") is on the
	///  -- DER-encoded value of poposkInput.  NOTE: If the CertReqMsg
	///  -- certReq CertTemplate contains the subject and publicKey values,
	///  -- then poposkInput MUST be omitted and the signature MUST be
	///  -- computed on the DER-encoded value of CertReqMsg certReq.  If
	///  -- the CertReqMsg certReq CertTemplate does not contain the public
	///  -- key and subject values, then poposkInput MUST be present and
	///  -- MUST be signed.  This strategy ensures that the public key is
	///  -- not present in both the poposkInput and CertReqMsg certReq
	///  -- CertTemplate fields.
	/// </code>
	/// </summary>
	/// <returns>a basic ASN.1 object representation.</returns>
	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(3);
		if (poposkInput != null) {
			v.Add(new DerTaggedObject(false, 0, poposkInput));
		}
		v.Add(algorithmIdentifier);
		v.Add(signature);
		return new DerSequence(v);
	}
}
