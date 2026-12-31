namespace Org.BouncyCastle.Asn1.Dvcs;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;
using IBerTags = Org.BouncyCastle.Asn1.IBerTags;

/// <summary>
/// <code>
///     TargetEtcChain ::= SEQUENCE {
///         target                       CertEtcToken,
///         chain                        SEQUENCE SIZE (1..MAX) OF
///                                         CertEtcToken OPTIONAL,
///         pathProcInput                [0] PathProcInput OPTIONAL
///     }
/// </code>
/// </summary>
public partial class TargetEtcChain : Asn1Encodable {
	private CertEtcToken target;

	private Asn1Sequence chain;

	private PathProcInput pathProcInput;

	public TargetEtcChain(CertEtcToken target) : this(target, null, null) {
	}

	public TargetEtcChain(CertEtcToken target, CertEtcToken[] chain) : this(target, chain, null) {
	}

	public TargetEtcChain(CertEtcToken target, PathProcInput pathProcInput) : this(target, null, pathProcInput) {
	}

	public TargetEtcChain(CertEtcToken target, CertEtcToken[] chain, PathProcInput pathProcInput) {
		this.target = target;
		if (chain != null) {
			this.chain = new DerSequence(chain);
		}
		this.pathProcInput = pathProcInput;
	}

	private TargetEtcChain(Asn1Sequence seq) {
		if (seq.Count < 1 || seq.Count > 3) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
		int i = 0;
		Asn1Encodable obj = seq.GetObjectAt(i++);
		this.target = CertEtcToken.GetInstance(obj);
		if (seq.Count > 1) {
			obj = seq.GetObjectAt(i++);
			if (obj is Asn1TaggedObject) {
				if (seq.Count > 2) {
					throw new System.ArgumentException("unexpected element at position " + i);
				}
				ExtractPathProcInput(obj);
			}
			else {
				this.chain = Asn1Sequence.GetInstance(obj);
				if (seq.Count > 2) {
					obj = seq.GetObjectAt(i);
					ExtractPathProcInput(obj);
				}
			}
		}
	}

	private void ExtractPathProcInput(Asn1Encodable obj) {
		Asn1TaggedObject tagged = Asn1TaggedObject.GetInstance(obj, IBerTags.ContextSpecific);
		switch (tagged.TagNo) {
		case 0:
			this.pathProcInput = PathProcInput.GetInstance(tagged, false);
			break;
		default:
			throw new System.ArgumentException("unknown tag encountered: " + tagged.TagNo);
		}
	}

	public static TargetEtcChain GetInstance(object obj) {
		if (obj is TargetEtcChain) {
			return (TargetEtcChain)obj;
		}
		else if (obj != null) {
			return new TargetEtcChain(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	public static TargetEtcChain GetInstance(Asn1TaggedObject obj, bool @explicit) {
		return GetInstance(Asn1Sequence.GetInstance(obj, @explicit));
	}

	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(3);
		v.Add(target);
		if (chain != null) {
			v.Add(chain);
		}
		if (pathProcInput != null) {
			v.Add(new DerTaggedObject(false, 0, pathProcInput));
		}
		return new DerSequence(v);
	}

	public override string ToString() {
		StringBuilder s = new StringBuilder();
		s.Append("TargetEtcChain {\n");
		s.Append("target: " + target + "\n");
		if (chain != null) {
			s.Append("chain: " + chain + "\n");
		}
		if (pathProcInput != null) {
			s.Append("pathProcInput: " + pathProcInput + "\n");
		}
		s.Append("}\n");
		return s.ToString();
	}

	public virtual CertEtcToken Target {
		get {
			return target;
		}
	}

	public virtual CertEtcToken[] Chain {
		get {
			if (chain != null) {
				return CertEtcToken.ArrayFromSequence(chain);
			}
			return null;
		}
	}

	public virtual PathProcInput PathProcInput {
		get {
			return pathProcInput;
		}
	}

	public static TargetEtcChain[] ArrayFromSequence(Asn1Sequence seq) {
		TargetEtcChain[] tmp = new TargetEtcChain[seq.Count];
		for (int i = 0; i != tmp.Length; i++) {
			tmp[i] = GetInstance(seq.GetObjectAt(i));
		}
		return tmp;
	}
}
