namespace Org.BouncyCastle.Asn1.X509;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

public partial class CertificatePolicies : Asn1Encodable {
	private readonly PolicyInformation[] policyInformation;

	private static PolicyInformation[] Copy(PolicyInformation[] policyInfo) {
		PolicyInformation[] result = new PolicyInformation[policyInfo.Length];
		JavaSystem.Arraycopy(policyInfo, 0, result, 0, policyInfo.Length);
		return result;
	}

	public static CertificatePolicies GetInstance(object obj) {
		if (obj is CertificatePolicies) {
			return (CertificatePolicies)obj;
		}
		if (obj != null) {
			return new CertificatePolicies(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	public static CertificatePolicies GetInstance(Asn1TaggedObject obj, bool @explicit) {
		return GetInstance(Asn1Sequence.GetInstance(obj, @explicit));
	}

	/// <summary>Retrieve a CertificatePolicies for a passed in Extensions object, if present.</summary>
	/// <param name="extensions">the extensions object to be examined.</param>
	/// <returns>the CertificatePolicies, null if the extension is not present.</returns>
	public static CertificatePolicies FromExtensions(global::Org.BouncyCastle.Asn1.X509.X509Extensions extensions) {
		Extensions extensions_ = Extensions.GetInstance(extensions);
		return GetInstance(Extensions.GetExtensionParsedValue(extensions_, Extension.certificatePolicies));
	}

	/// <summary>Construct a CertificatePolicies object containing one PolicyInformation.</summary>
	/// <param name="name">the name to be contained.</param>
	public CertificatePolicies(PolicyInformation name) {
		this.policyInformation = new PolicyInformation[] { name };
	}

	public CertificatePolicies(PolicyInformation[] policyInformation) {
		this.policyInformation = Copy(policyInformation);
	}

	private CertificatePolicies(Asn1Sequence seq) {
		if (seq.Count < 1) {
			throw new System.ArgumentException("Minimum sequence size is 1", "seq");
		}
		this.policyInformation = new PolicyInformation[seq.Count];
		for (int i = 0; i != seq.Count; i++) {
			policyInformation[i] = global::Org.BouncyCastle.Asn1.X509.PolicyInformation.GetInstance(seq.GetObjectAt(i));
		}
	}

	public virtual PolicyInformation[] PolicyInformation {
		get {
			return Copy(policyInformation);
		}
	}

	public virtual PolicyInformation GetPolicyInformation(DerObjectIdentifier policyIdentifier) {
		for (int i = 0; i != policyInformation.Length; i++) {
			if (policyIdentifier.Equals(policyInformation[i].PolicyIdentifier)) {
				return policyInformation[i];
			}
		}
		return null;
	}

	/// <summary>Produce an object suitable for an ASN1OutputStream.</summary>
	/// <remarks>
	/// <code>
	/// CertificatePolicies ::= SEQUENCE SIZE {1..MAX} OF PolicyInformation
	/// </code>
	/// </remarks>
	public override Asn1Object ToAsn1Object() {
		return new DerSequence(policyInformation);
	}

	public override string ToString() {
		StringBuilder p = new StringBuilder();
		for (int i = 0; i < policyInformation.Length; i++) {
			if (p.Length() != 0) {
				p.Append(", ");
			}
			p.Append(policyInformation[i]);
		}
		return "CertificatePolicies: [" + p + "]";
	}
}
