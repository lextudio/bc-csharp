namespace Org.BouncyCastle.Asn1.Crmf;

using Org.BouncyCastle.Sharpen;
using AlgorithmIdentifier = Org.BouncyCastle.Asn1.X509.AlgorithmIdentifier;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using ICmpObjectIdentifiers = Org.BouncyCastle.Asn1.Cmp.ICmpObjectIdentifiers;
using DerBitString = Org.BouncyCastle.Asn1.DerBitString;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using PbmParameter = Org.BouncyCastle.Asn1.Cmp.PbmParameter;

/// <summary>Password-based MAC value for use with POPOSigningKeyInput.</summary>
public partial class PKMacValue : Asn1Encodable {
	private AlgorithmIdentifier algId;

	private DerBitString value;

	private PKMacValue(Asn1Sequence seq) {
		if (seq.Count != 2) {
			throw new System.ArgumentException("expected sequence size of 2");
		}
		algId = AlgorithmIdentifier.GetInstance(seq.GetObjectAt(0));
		value = DerBitString.GetInstance(seq.GetObjectAt(1));
	}

	/// <summary>Creates a new PKMACValue.</summary>
	/// <param name="params">parameters for password-based MAC</param>
	/// <param name="value">MAC of the DER-encoded SubjectPublicKeyInfo</param>
	public PKMacValue(PbmParameter @params, DerBitString value) : this(new AlgorithmIdentifier(ICmpObjectIdentifiers.passwordBasedMac, @params), value) {
	}

	/// <summary>Creates a new PKMACValue.</summary>
	/// <param name="aid">CMPObjectIdentifiers.passwordBasedMAC, with PBMParameter</param>
	/// <param name="value">MAC of the DER-encoded SubjectPublicKeyInfo</param>
	public PKMacValue(AlgorithmIdentifier aid, DerBitString value) {
		this.algId = aid;
		this.value = value;
	}

	public static PKMacValue GetInstance(object o) {
		if (o is PKMacValue) {
			return (PKMacValue)o;
		}
		if (o != null) {
			return new PKMacValue(Asn1Sequence.GetInstance(o));
		}
		return null;
	}

	public static PKMacValue GetInstance(Asn1TaggedObject obj, bool isExplicit) {
		return GetInstance(Asn1Sequence.GetInstance(obj, isExplicit));
	}

	public virtual AlgorithmIdentifier AlgID {
		get {
			return algId;
		}
	}

	public virtual DerBitString Value {
		get {
			return value;
		}
	}

	/// <summary>
	/// <code>
	/// PKMACValue ::= SEQUENCE {
	///      algId  AlgorithmIdentifier,
	///      -- algorithm value shall be PasswordBasedMac 1.2.840.113533.7.66.13
	///      -- parameter value is PBMParameter
	///      value  BIT STRING }
	/// </code>
	/// </summary>
	/// <returns>a basic ASN.1 object representation.</returns>
	public override Asn1Object ToAsn1Object() {
		return new DerSequence(algId, value);
	}
}
