namespace Org.BouncyCastle.Asn1.Cmp;

using Org.BouncyCastle.Sharpen;
using AlgorithmIdentifier = Org.BouncyCastle.Asn1.X509.AlgorithmIdentifier;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1OctetString = Org.BouncyCastle.Asn1.Asn1OctetString;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using DerOctetString = Org.BouncyCastle.Asn1.DerOctetString;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;
using EnvelopedData = Org.BouncyCastle.Asn1.Cms.EnvelopedData;
using GeneralName = Org.BouncyCastle.Asn1.X509.GeneralName;
using IBerTags = Org.BouncyCastle.Asn1.IBerTags;

/// <summary>
/// <code>
/// Challenge ::= SEQUENCE {
///          owf                 AlgorithmIdentifier  OPTIONAL,
///
///          -- MUST be present in the first Challenge; MAY be omitted in
///          -- any subsequent Challenge in POPODecKeyChallContent (if
///          -- omitted, then the owf used in the immediately preceding
///          -- Challenge is to be used).
///
///          witness             OCTET STRING,
///          -- the result of applying the one-way function (owf) to a
///          -- randomly-generated INTEGER, A.  [Note that a different
///          -- INTEGER MUST be used for each Challenge.]
///          challenge           OCTET STRING   -- deprecated
///          -- the encryption (under the public key for which the cert.
///          -- request is being made) of Rand
///          encryptedRand [0] EnvelopedData OPTIONAL
///     }
///
///     Rand ::= SEQUENCE {
///           int      INTEGER, -- the randomly-generated INTEGER A (above)
///           sender   GeneralName -- the sender's name (as included in PKIHeader)
///      }
/// </code>
/// </summary>
public partial class Challenge : Asn1Encodable {
	private readonly AlgorithmIdentifier owf;

	private readonly Asn1OctetString witness;

	private readonly Asn1OctetString challenge;

	private readonly EnvelopedData encryptedRand;

	private Challenge(Asn1Sequence seq) {
		int index = 0;
		if (seq.GetObjectAt(0).ToAsn1Object() is Asn1Sequence) {
			owf = AlgorithmIdentifier.GetInstance(seq.GetObjectAt(index++));
		}
		else {
			owf = null;
		}
		witness = Asn1OctetString.GetInstance(seq.GetObjectAt(index++));
		challenge = Asn1OctetString.GetInstance(seq.GetObjectAt(index++));
		if (seq.Count > index) {
			if (challenge.GetOctets().Length != 0) {
				throw new System.ArgumentException("ambigous challenge");
			}
			encryptedRand = EnvelopedData.GetInstance(Asn1TaggedObject.GetInstance(seq.GetObjectAt(index++), IBerTags.ContextSpecific, 0), true);
		}
		else {
			encryptedRand = null;
		}
		if (index != seq.Count) {
			throw new System.ArgumentException("unexpected element at position " + index);
		}
	}

	public Challenge(byte[] witness, byte[] challenge) : this(null, witness, challenge) {
	}

	public Challenge(byte[] witness, EnvelopedData encryptedRand) : this(null, witness, encryptedRand) {
	}

	public Challenge(AlgorithmIdentifier owf, byte[] witness, byte[] challenge) {
		this.owf = owf;
		this.witness = new DerOctetString(witness);
		this.challenge = new DerOctetString(challenge);
		this.encryptedRand = null;
	}

	public Challenge(AlgorithmIdentifier owf, byte[] witness, EnvelopedData encryptedRand) {
		this.owf = owf;
		this.witness = new DerOctetString(witness);
		this.challenge = new DerOctetString(new byte[0]);
		this.encryptedRand = encryptedRand;
	}

	public static Challenge GetInstance(object o) {
		if (o is Challenge) {
			return (Challenge)o;
		}
		if (o != null) {
			return new Challenge(Asn1Sequence.GetInstance(o));
		}
		return null;
	}

	public virtual AlgorithmIdentifier Owf {
		get {
			return owf;
		}
	}

	public virtual global::Org.BouncyCastle.Asn1.Asn1OctetString Witness {
		get {
			return Org.BouncyCastle.Sharpen.NetTypes.ToOctets(witness.GetOctets());
		}
	}

	public virtual bool IsEncryptedRand {
		get {
			return encryptedRand != null;
		}
	}

	public virtual byte[] GetChallenge() {
		return challenge.GetOctets();
	}

	public virtual EnvelopedData EncryptedRand {
		get {
			return encryptedRand;
		}
	}

	/// <summary>
	/// <code>
	/// Challenge ::= SEQUENCE {
	///          owf                 AlgorithmIdentifier  OPTIONAL,
	///
	///          -- MUST be present in the first Challenge; MAY be omitted in
	///          -- any subsequent Challenge in POPODecKeyChallContent (if
	///          -- omitted, then the owf used in the immediately preceding
	///          -- Challenge is to be used).
	///
	///          witness             OCTET STRING,
	///          -- the result of applying the one-way function (owf) to a
	///          -- randomly-generated INTEGER, A.  [Note that a different
	///          -- INTEGER MUST be used for each Challenge.]
	///          challenge           OCTET STRING   -- deprecated
	///          -- the encryption (under the public key for which the cert.
	///          -- request is being made) of Rand
	///          encryptedRand [0] EnvelopedData OPTIONAL
	///     }
	///
	///     Rand ::= SEQUENCE {
	///           int      INTEGER, -- the randomly-generated INTEGER A (above)
	///           sender   GeneralName -- the sender's name (as included in PKIHeader)
	///      }
	/// </code>
	/// </summary>
	/// <returns>a basic ASN.1 object representation.</returns>
	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(3);
		v.AddOptional(owf);
		v.Add(witness);
		v.Add(challenge);
		if (encryptedRand != null) {
			v.Add(new DerTaggedObject(0, encryptedRand));
		}
		return new DerSequence(v);
	}

	/// <summary>Rand is the inner type</summary>
	public partial class Rand : Asn1Encodable {
		internal readonly DerInteger integer;

		internal readonly GeneralName sender;

		public Rand(byte[] integer, GeneralName sender) : this(new DerInteger(integer), sender) {
		}

		public Rand(DerInteger integer, GeneralName sender) {
			this.integer = integer;
			this.sender = sender;
		}

		internal Rand(Asn1Sequence seq) {
			if (seq.Count != 2) {
				throw new System.ArgumentException("expected sequence size of 2");
			}
			this.integer = DerInteger.GetInstance(seq.GetObjectAt(0));
			this.sender = GeneralName.GetInstance(seq.GetObjectAt(1));
		}

		public static Challenge.Rand GetInstance(object o) {
			if (o is Challenge.Rand) {
				return (Challenge.Rand)o;
			}
			if (o != null) {
				return new Challenge.Rand(Asn1Sequence.GetInstance(o));
			}
			return null;
		}

		public virtual DerInteger Int {
			get {
				return integer;
			}
		}

		public virtual GeneralName Sender {
			get {
				return sender;
			}
		}

		public override Asn1Object ToAsn1Object() {
			return new DerSequence(integer, sender);
		}
	}
}
