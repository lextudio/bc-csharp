namespace Org.BouncyCastle.Asn1.Crmf;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using GeneralName = Org.BouncyCastle.Asn1.X509.GeneralName;

/// <summary>
/// <code>
/// SinglePubInfo ::= SEQUENCE {
///        pubMethod    INTEGER {
///           dontCare    (0),
///           x500        (1),
///           web         (2),
///           ldap        (3) },
///       pubLocation  GeneralName OPTIONAL }
/// </code>
/// </summary>
public partial class SinglePubInfo : Asn1Encodable {
	public static readonly DerInteger dontCare = DerInteger.ValueOf(0);

	public static readonly DerInteger x500 = DerInteger.ValueOf(1);

	public static readonly DerInteger web = DerInteger.ValueOf(2);

	public static readonly DerInteger ldap = DerInteger.ValueOf(3);

	private DerInteger pubMethod;

	private GeneralName pubLocation;

	private SinglePubInfo(Asn1Sequence seq) {
		if (seq.Count < 1 || seq.Count > 2) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
		pubMethod = DerInteger.GetInstance(seq.GetObjectAt(0));
		if (seq.Count == 2) {
			pubLocation = GeneralName.GetInstance(seq.GetObjectAt(1));
		}
	}

	public SinglePubInfo(DerInteger pubMethod, GeneralName pubLocation) {
		this.pubMethod = pubMethod;
		this.pubLocation = pubLocation;
	}

	public static SinglePubInfo GetInstance(object o) {
		if (o is SinglePubInfo) {
			return (SinglePubInfo)o;
		}
		if (o != null) {
			return new SinglePubInfo(Asn1Sequence.GetInstance(o));
		}
		return null;
	}

	public virtual DerInteger PubMethod {
		get {
			return pubMethod;
		}
	}

	public virtual GeneralName PubLocation {
		get {
			return pubLocation;
		}
	}

	/// <summary>Return the primitive representation of SinglePubInfo.</summary>
	/// <returns>a basic ASN.1 object representation.</returns>
	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(2);
		v.Add(pubMethod);
		if (pubLocation != null) {
			v.Add(pubLocation);
		}
		return new DerSequence(v);
	}
}
