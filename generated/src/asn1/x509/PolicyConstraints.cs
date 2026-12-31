namespace Org.BouncyCastle.Asn1.X509;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;
using IBerTags = Org.BouncyCastle.Asn1.IBerTags;

/// <summary>PKIX RFC 5280</summary>
/// <remarks>
/// <code>
/// id-ce-policyConstraints OBJECT IDENTIFIER ::=  { id-ce 36 }
///
/// PolicyConstraints ::= SEQUENCE {
///      requireExplicitPolicy           [0] SkipCerts OPTIONAL,
///      inhibitPolicyMapping            [1] SkipCerts OPTIONAL }
///
/// SkipCerts ::= INTEGER (0..MAX)
/// </code>
/// </remarks>
public partial class PolicyConstraints : Asn1Encodable {
	private BigInteger requireExplicitPolicyMapping;

	private BigInteger inhibitPolicyMapping;

	public PolicyConstraints(BigInteger requireExplicitPolicyMapping, BigInteger inhibitPolicyMapping) {
		this.requireExplicitPolicyMapping = requireExplicitPolicyMapping;
		this.inhibitPolicyMapping = inhibitPolicyMapping;
	}

	private PolicyConstraints(Asn1Sequence seq) {
		int lastTagNo = -1;
		for (int i = 0; i != seq.Count; i++) {
			Asn1TaggedObject to = Asn1TaggedObject.GetInstance(seq.GetObjectAt(i), IBerTags.ContextSpecific);
			if (to.TagNo <= lastTagNo) {
				throw new System.ArgumentException("tag [" + to.TagNo + "] repeated or out of order");
			}
			lastTagNo = to.TagNo;
			if (to.TagNo == 0) {
				requireExplicitPolicyMapping = DerInteger.GetInstance(to, false).Value;
			}
			else if (to.TagNo == 1) {
				inhibitPolicyMapping = DerInteger.GetInstance(to, false).Value;
			}
			else {
				throw new System.ArgumentException("unknown tag encountered.");
			}
		}
	}

	public static PolicyConstraints GetInstance(object obj) {
		if (obj is PolicyConstraints) {
			return (PolicyConstraints)obj;
		}
		if (obj != null) {
			return new PolicyConstraints(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	public static PolicyConstraints FromExtensions(Extensions extensions) {
		return GetInstance(Extensions.GetExtensionParsedValue(extensions, Extension.policyConstraints));
	}

	public virtual BigInteger RequireExplicitPolicyMapping {
		get {
			return requireExplicitPolicyMapping;
		}
	}

	public virtual BigInteger InhibitPolicyMapping {
		get {
			return inhibitPolicyMapping;
		}
	}

	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(2);
		if (requireExplicitPolicyMapping != null) {
			v.Add(new DerTaggedObject(false, 0, new DerInteger(requireExplicitPolicyMapping)));
		}
		if (inhibitPolicyMapping != null) {
			v.Add(new DerTaggedObject(false, 1, new DerInteger(inhibitPolicyMapping)));
		}
		return new DerSequence(v);
	}
}
