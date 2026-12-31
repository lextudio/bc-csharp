namespace Org.BouncyCastle.Asn1.X509;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/// <summary>The AccessDescription object.</summary>
/// <remarks>
/// <code>
/// AccessDescription  ::=  SEQUENCE {
///       accessMethod          OBJECT IDENTIFIER,
///       accessLocation        GeneralName  }
/// </code>
/// </remarks>
public partial class AccessDescription : Asn1Encodable {
	public static readonly DerObjectIdentifier IdADCAIssuers = new DerObjectIdentifier("1.3.6.1.5.5.7.48.2");

	public static readonly DerObjectIdentifier IdADOcsp = new DerObjectIdentifier("1.3.6.1.5.5.7.48.1");

	internal DerObjectIdentifier accessMethod = null;

	internal GeneralName accessLocation = null;

	public static AccessDescription GetInstance(object obj) {
		if (obj is AccessDescription) {
			return (AccessDescription)obj;
		}
		else if (obj != null) {
			return new AccessDescription(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	private AccessDescription(Asn1Sequence seq) {
		if (seq.Count != 2) {
			throw new System.ArgumentException("wrong number of elements in sequence");
		}
		accessMethod = DerObjectIdentifier.GetInstance(seq.GetObjectAt(0));
		accessLocation = GeneralName.GetInstance(seq.GetObjectAt(1));
	}

	/// <summary>create an AccessDescription with the oid and location provided.</summary>
	public AccessDescription(DerObjectIdentifier oid, GeneralName location) {
		accessMethod = oid;
		accessLocation = location;
	}

	/// <returns>the access method.</returns>
	public virtual DerObjectIdentifier AccessMethod {
		get {
			return accessMethod;
		}
	}

	/// <returns>the access location</returns>
	public virtual GeneralName AccessLocation {
		get {
			return accessLocation;
		}
	}

	public override Asn1Object ToAsn1Object() {
		return new DerSequence(accessMethod, accessLocation);
	}

	public override string ToString() {
		return ("AccessDescription: Oid(" + this.accessMethod.Id + ")");
	}
}
