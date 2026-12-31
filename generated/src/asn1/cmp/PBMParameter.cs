namespace Org.BouncyCastle.Asn1.Cmp;

using Org.BouncyCastle.Sharpen;
using AlgorithmIdentifier = Org.BouncyCastle.Asn1.X509.AlgorithmIdentifier;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1OctetString = Org.BouncyCastle.Asn1.Asn1OctetString;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using DerOctetString = Org.BouncyCastle.Asn1.DerOctetString;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/// <summary>
/// PBMParameter ::= SEQUENCE {
///          salt                OCTET STRING,
///          -- note:  implementations MAY wish to limit acceptable sizes
///          -- of this string to values appropriate for their environment
///          -- in order to reduce the risk of denial-of-service attacks
///          owf                 AlgorithmIdentifier,
///          -- AlgId for a One-Way Function (SHA-1 recommended)
///          iterationCount      INTEGER,
///          -- number of times the OWF is applied
///          -- note:  implementations MAY wish to limit acceptable sizes
///          -- of this integer to values appropriate for their environment
///          -- in order to reduce the risk of denial-of-service attacks
///          mac                 AlgorithmIdentifier
///          -- the MAC AlgId (e.g., DES-MAC, Triple-DES-MAC [PKCS11],
///      }   -- or HMAC [RFC2104, RFC2202])
/// </summary>
public partial class PbmParameter : Asn1Encodable {
	private readonly Asn1OctetString salt;

	private readonly AlgorithmIdentifier owf;

	private readonly DerInteger iterationCount;

	private readonly AlgorithmIdentifier mac;

	private PbmParameter(Asn1Sequence seq) {
		if (seq.Count != 4) {
			throw new System.ArgumentException("expected sequence size of 4");
		}
		salt = Asn1OctetString.GetInstance(seq.GetObjectAt(0));
		owf = AlgorithmIdentifier.GetInstance(seq.GetObjectAt(1));
		iterationCount = DerInteger.GetInstance(seq.GetObjectAt(2));
		mac = AlgorithmIdentifier.GetInstance(seq.GetObjectAt(3));
	}

	public PbmParameter(byte[] salt, AlgorithmIdentifier owf, int iterationCount, AlgorithmIdentifier mac) : this(new DerOctetString(salt), owf, DerInteger.ValueOf(iterationCount), mac) {
	}

	public PbmParameter(Asn1OctetString salt, AlgorithmIdentifier owf, DerInteger iterationCount, AlgorithmIdentifier mac) {
		this.salt = salt;
		this.owf = owf;
		this.iterationCount = iterationCount;
		this.mac = mac;
	}

	public static PbmParameter GetInstance(object o) {
		if (o is PbmParameter) {
			return (PbmParameter)o;
		}
		if (o != null) {
			return new PbmParameter(Asn1Sequence.GetInstance(o));
		}
		return null;
	}

	public virtual Asn1OctetString Salt {
		get {
			return salt;
		}
	}

	public virtual AlgorithmIdentifier Owf {
		get {
			return owf;
		}
	}

	public virtual DerInteger IterationCount {
		get {
			return iterationCount;
		}
	}

	public virtual AlgorithmIdentifier Mac {
		get {
			return mac;
		}
	}

	/// <summary>
	/// <code>
	///  PBMParameter ::= SEQUENCE {
	///                        salt                OCTET STRING,
	///                        -- note:  implementations MAY wish to limit acceptable sizes
	///                        -- of this string to values appropriate for their environment
	///                        -- in order to reduce the risk of denial-of-service attacks
	///                        owf                 AlgorithmIdentifier,
	///                        -- AlgId for a One-Way Function (SHA-1 recommended)
	///                        iterationCount      INTEGER,
	///                        -- number of times the OWF is applied
	///                        -- note:  implementations MAY wish to limit acceptable sizes
	///                        -- of this integer to values appropriate for their environment
	///                        -- in order to reduce the risk of denial-of-service attacks
	///                        mac                 AlgorithmIdentifier
	///                        -- the MAC AlgId (e.g., DES-MAC, Triple-DES-MAC [PKCS11],
	///    }   -- or HMAC [RFC2104, RFC2202])
	/// </code>
	/// </summary>
	/// <returns>a basic ASN.1 object representation.</returns>
	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(4);
		v.Add(salt);
		v.Add(owf);
		v.Add(iterationCount);
		v.Add(mac);
		return new DerSequence(v);
	}
}
