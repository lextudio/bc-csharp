namespace Org.BouncyCastle.Asn1.Crmf;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1OctetString = Org.BouncyCastle.Asn1.Asn1OctetString;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using DerOctetString = Org.BouncyCastle.Asn1.DerOctetString;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using IssuerAndSerialNumber = Org.BouncyCastle.Asn1.Cms.IssuerAndSerialNumber;

/// <summary>From RFC 2875 for Diffie-Hellman POP.</summary>
/// <remarks>
/// <code>
///     DhSigStatic ::= SEQUENCE {
///         IssuerAndSerial IssuerAndSerialNumber OPTIONAL,
///         hashValue       MessageDigest
///     }
/// </code>
/// </remarks>
public partial class DhSigStatic : Asn1Encodable {
	private readonly IssuerAndSerialNumber issuerAndSerial;

	private readonly Asn1OctetString hashValue;

	public DhSigStatic(byte[] hashValue) : this(null, hashValue) {
	}

	public DhSigStatic(IssuerAndSerialNumber issuerAndSerial, byte[] hashValue) {
		this.issuerAndSerial = issuerAndSerial;
		this.hashValue = new DerOctetString(Arrays.Clone(hashValue));
	}

	private DhSigStatic(Asn1Sequence seq) {
		if (seq.Count == 1) {
			issuerAndSerial = null;
			hashValue = Asn1OctetString.GetInstance(seq.GetObjectAt(0));
		}
		else if (seq.Count == 2) {
			issuerAndSerial = IssuerAndSerialNumber.GetInstance(seq.GetObjectAt(0));
			hashValue = Asn1OctetString.GetInstance(seq.GetObjectAt(1));
		}
		else {
			throw new System.ArgumentException("sequence wrong length for DhSigStatic");
		}
	}

	public static DhSigStatic GetInstance(object o) {
		if (o is DhSigStatic) {
			return (DhSigStatic)o;
		}
		else if (o != null) {
			return new DhSigStatic(Asn1Sequence.GetInstance(o));
		}
		return null;
	}

	public virtual IssuerAndSerialNumber IssuerAndSerial {
		get {
			return issuerAndSerial;
		}
	}

	public virtual byte[] HashValue {
		get {
			return Arrays.Clone(hashValue.Octets);
		}
	}

	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(2);
		if (issuerAndSerial != null) {
			v.Add(issuerAndSerial);
		}
		v.Add(hashValue);
		return new DerSequence(v);
	}
}
