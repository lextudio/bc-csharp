namespace Org.BouncyCastle.Asn1.X509;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/*
 * PolicyMappings V3 extension, described in RFC3280.
 * <pre>
 *    PolicyMappings ::= SEQUENCE SIZE (1..MAX) OF SEQUENCE {
 *      issuerDomainPolicy      CertPolicyId,
 *      subjectDomainPolicy     CertPolicyId }
 * </pre>
 *
 * @see <a href="https://www.faqs.org/rfc/rfc3280.txt">RFC 3280, section 4.2.1.6</a>
 */
public partial class PolicyMappings : Asn1Encodable {
	internal Asn1Sequence seq = null;

	public static PolicyMappings GetInstance(object obj) {
		if (obj is PolicyMappings) {
			return (PolicyMappings)obj;
		}
		if (obj != null) {
			return new PolicyMappings(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	/*
	 * Creates a new <code>PolicyMappings</code> instance.
	 *
	 * @param seq an <code>ASN1Sequence</code> constructed as specified
	 *            in RFC 3280
	 */
	private PolicyMappings(Asn1Sequence seq) {
		if (seq.Count < 1) {
			throw new System.ArgumentException("Minimum sequence size is 1");
		}
		this.seq = seq;
	}

	/*
	 * Creates a new <code>PolicyMappings</code> instance.
	 *
	 * @param mappings a <code>HashMap</code> value that maps
	 *                 <code>String</code> oids
	 *                 to other <code>String</code> oids.
	 * @deprecated use CertPolicyId constructors.
	 */
	public PolicyMappings(System.Collections.Generic.IDictionary<System.String,System.String> mappings) {
		Hashtable<object, object> mappings_ = Org.BouncyCastle.Sharpen.NetCollections.From(mappings, (Hashtable<object, object>)null);
		Asn1EncodableVector dev = new Asn1EncodableVector(mappings_.Size());
		Enumeration<object> it = mappings_.Keys();
		while (it.HasMoreElements()) {
			string idp = (string)it.NextElement();
			string sdp = (string)mappings_.Get(idp);
			dev.Add(new DerSequence(new DerObjectIdentifier(idp), new DerObjectIdentifier(sdp)));
		}
		seq = new DerSequence(dev);
	}

	public PolicyMappings(CertPolicyID issuerDomainPolicy, CertPolicyID subjectDomainPolicy) {
		seq = new DerSequence(new DerSequence(issuerDomainPolicy, subjectDomainPolicy));
	}

	public PolicyMappings(CertPolicyID[] issuerDomainPolicy, CertPolicyID[] subjectDomainPolicy) {
		Asn1EncodableVector dev = new Asn1EncodableVector(issuerDomainPolicy.Length);
		for (int i = 0; i != issuerDomainPolicy.Length; i++) {
			dev.Add(new DerSequence(issuerDomainPolicy[i], subjectDomainPolicy[i]));
		}
		seq = new DerSequence(dev);
	}

	public override Asn1Object ToAsn1Object() {
		return seq;
	}
}
