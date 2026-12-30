namespace Org.BouncyCastle.Asn1.BC;

using Org.BouncyCastle.Sharpen;
using AlgorithmIdentifier = Org.BouncyCastle.Asn1.X509.AlgorithmIdentifier;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1OctetString = Org.BouncyCastle.Asn1.Asn1OctetString;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using DerBitString = Org.BouncyCastle.Asn1.DerBitString;
using DerOctetString = Org.BouncyCastle.Asn1.DerOctetString;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using GeneralName = Org.BouncyCastle.Asn1.X509.GeneralName;
using GeneralNames = Org.BouncyCastle.Asn1.X509.GeneralNames;

/*
 * Based on External Keys And Signatures For Use In Internet PKI
 * draft-ounsworth-pq-external-pubkeys-00
 * <pre>
 *  ExternalValue ::= SEQUENCE {
 *      location GeneralNames,    # MUST refer to a DER encoded SubjectPublicKeyInfo/Signature  (may be Base64)
 *      hashAlg AlgorithmIdentifier,
 *      hashVal OCTET STRING }
 * </pre>
 */
public partial class ExternalValue : Asn1Encodable {
	private readonly GeneralNames location;

	private readonly AlgorithmIdentifier hashAlg;

	private readonly byte[] hashValue;

	public ExternalValue(GeneralName location, AlgorithmIdentifier hashAlg, byte[] hashVal) {
		this.location = new GeneralNames(location);
		this.hashAlg = hashAlg;
		this.hashValue = Arrays.Clone(hashVal);
	}

	private ExternalValue(Asn1Sequence seq) {
		if (seq.Count == 3) {
			location = GeneralNames.GetInstance(seq.GetObjectAt(0));
			hashAlg = AlgorithmIdentifier.GetInstance(seq.GetObjectAt(1));
			if (seq.GetObjectAt(2) is DerBitString) {
				hashValue = DerBitString.GetInstance(seq.GetObjectAt(2)).GetOctets();
			}
			else {
				hashValue = Asn1OctetString.GetInstance(seq.GetObjectAt(2)).GetOctets();
			}
		}
		else {
			throw new System.ArgumentException("unknown sequence");
		}
	}

	public static ExternalValue GetInstance(object o) {
		if (o is ExternalValue) {
			return (ExternalValue)o;
		}
		else if (o != null) {
			return new ExternalValue(Asn1Sequence.GetInstance(o));
		}
		return null;
	}

	public virtual GeneralName GetLocation() {
		return location.GetNames()[0];
	}

	public virtual GeneralName[] GetLocations() {
		return location.GetNames();
	}

	public virtual AlgorithmIdentifier GetHashAlg() {
		return hashAlg;
	}

	public virtual byte[] GetHashValue() {
		return Arrays.Clone(hashValue);
	}

	/*
	 * Get the hash value as a BIT STRING.
	 *
	 * @return the hash value as a BIT STRING
	 * @deprecated use getHash(), the internal encoding is now an OCTET STRING
	 */
	public virtual DerBitString GetHashVal() {
		return new DerBitString(hashValue);
	}

	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector();
		v.Add(location);
		v.Add(hashAlg);
		v.Add(new DerOctetString(hashValue));
		return new DerSequence(v);
	}
}
