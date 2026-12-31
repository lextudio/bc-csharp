namespace Org.BouncyCastle.Asn1.Dvcs;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DerBoolean = Org.BouncyCastle.Asn1.DerBoolean;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;
using IBerTags = Org.BouncyCastle.Asn1.IBerTags;
using PolicyInformation = Org.BouncyCastle.Asn1.X509.PolicyInformation;

/// <summary>
/// <code>
///     PathProcInput ::= SEQUENCE {
///         acceptablePolicySet          SEQUENCE SIZE (1..MAX) OF
///                                         PolicyInformation,
///         inhibitPolicyMapping         BOOLEAN DEFAULT FALSE,
///         explicitPolicyReqd           [0] BOOLEAN DEFAULT FALSE ,
///         inhibitAnyPolicy             [1] BOOLEAN DEFAULT FALSE
///     }
/// </code>
/// </summary>
public partial class PathProcInput : Asn1Encodable {
	private PolicyInformation[] acceptablePolicySet;

	private bool inhibitPolicyMapping = false;

	private bool explicitPolicyReqd = false;

	private bool inhibitAnyPolicy = false;

	public PathProcInput(PolicyInformation[] acceptablePolicySet) {
		this.acceptablePolicySet = Copy(acceptablePolicySet);
	}

	public PathProcInput(PolicyInformation[] acceptablePolicySet, bool inhibitPolicyMapping, bool explicitPolicyReqd, bool inhibitAnyPolicy) {
		this.acceptablePolicySet = Copy(acceptablePolicySet);
		this.inhibitPolicyMapping = inhibitPolicyMapping;
		this.explicitPolicyReqd = explicitPolicyReqd;
		this.inhibitAnyPolicy = inhibitAnyPolicy;
	}

	private static PolicyInformation[] FromSequence(Asn1Sequence seq) {
		PolicyInformation[] tmp = new PolicyInformation[seq.Count];
		for (int i = 0; i != tmp.Length; i++) {
			tmp[i] = PolicyInformation.GetInstance(seq.GetObjectAt(i));
		}
		return tmp;
	}

	public static PathProcInput GetInstance(object obj) {
		if (obj is PathProcInput) {
			return (PathProcInput)obj;
		}
		else if (obj != null) {
			Asn1Sequence seq = Asn1Sequence.GetInstance(obj);
			Asn1Sequence policies = Asn1Sequence.GetInstance(seq.GetObjectAt(0));
			PathProcInput result = new PathProcInput(FromSequence(policies));
			// inhibitPolicyMapping, then explicitPolicyReqd [0] and inhibitAnyPolicy [1], each optional, in that order
			int i = 1;
			if (i < seq.Count && seq.GetObjectAt(i) is DerBoolean) {
				result.SetInhibitPolicyMapping(DerBoolean.GetInstance(seq.GetObjectAt(i++)).IsTrue);
			}
			int lastTagNo = -1;
			for (; i < seq.Count; i++) {
				Asn1TaggedObject t = Asn1TaggedObject.GetInstance(seq.GetObjectAt(i), IBerTags.ContextSpecific);
				if (t.TagNo <= lastTagNo) {
					throw new System.ArgumentException("tag [" + t.TagNo + "] repeated or out of order");
				}
				lastTagNo = t.TagNo;
				DerBoolean x;
				switch (t.TagNo) {
				case 0:
					x = DerBoolean.GetInstance(t, false);
					result.SetExplicitPolicyReqd(x.IsTrue);
					break;
				case 1:
					x = DerBoolean.GetInstance(t, false);
					result.SetInhibitAnyPolicy(x.IsTrue);
					break;
				default:
					throw new System.ArgumentException("unknown tag encountered: " + t.TagNo);
				}
			}
			return result;
		}
		return null;
	}

	public static PathProcInput GetInstance(Asn1TaggedObject obj, bool @explicit) {
		return GetInstance(Asn1Sequence.GetInstance(obj, @explicit));
	}

	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(4);
		{
			Asn1EncodableVector pV = new Asn1EncodableVector(acceptablePolicySet.Length);
			for (int i = 0; i != acceptablePolicySet.Length; i++) {
				pV.Add(acceptablePolicySet[i]);
			}
			v.Add(new DerSequence(pV));
		}
		if (inhibitPolicyMapping) {
			v.Add(DerBoolean.GetInstance(inhibitPolicyMapping));
		}
		if (explicitPolicyReqd) {
			v.Add(new DerTaggedObject(false, 0, DerBoolean.GetInstance(explicitPolicyReqd)));
		}
		if (inhibitAnyPolicy) {
			v.Add(new DerTaggedObject(false, 1, DerBoolean.GetInstance(inhibitAnyPolicy)));
		}
		return new DerSequence(v);
	}

	public override string ToString() {
		return "PathProcInput: {\n" + "acceptablePolicySet: " + Arrays.AsList<PolicyInformation>(acceptablePolicySet) + "\n" + "inhibitPolicyMapping: " + Strings.Of(inhibitPolicyMapping) + "\n" + "explicitPolicyReqd: " + Strings.Of(explicitPolicyReqd) + "\n" + "inhibitAnyPolicy: " + Strings.Of(inhibitAnyPolicy) + "\n" + "}\n";
	}

	public virtual PolicyInformation[] AcceptablePolicySet {
		get {
			return Copy(acceptablePolicySet);
		}
	}

	public virtual bool IsInhibitPolicyMapping {
		get {
			return inhibitPolicyMapping;
		}
	}

	private void SetInhibitPolicyMapping(bool inhibitPolicyMapping) {
		this.inhibitPolicyMapping = inhibitPolicyMapping;
	}

	public virtual bool IsExplicitPolicyReqd {
		get {
			return explicitPolicyReqd;
		}
	}

	private void SetExplicitPolicyReqd(bool explicitPolicyReqd) {
		this.explicitPolicyReqd = explicitPolicyReqd;
	}

	public virtual bool IsInhibitAnyPolicy {
		get {
			return inhibitAnyPolicy;
		}
	}

	private void SetInhibitAnyPolicy(bool inhibitAnyPolicy) {
		this.inhibitAnyPolicy = inhibitAnyPolicy;
	}

	private PolicyInformation[] Copy(PolicyInformation[] policySet) {
		PolicyInformation[] rv = new PolicyInformation[policySet.Length];
		JavaSystem.Arraycopy(policySet, 0, rv, 0, rv.Length);
		return rv;
	}
}
