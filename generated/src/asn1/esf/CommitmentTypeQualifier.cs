namespace Org.BouncyCastle.Asn1.Esf;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/// <summary>Commitment type qualifiers, used in the Commitment-Type-Indication attribute (RFC3126).</summary>
/// <remarks>
/// <code>
///   CommitmentTypeQualifier ::= SEQUENCE {
///       commitmentTypeIdentifier  CommitmentTypeIdentifier,
///       qualifier          ANY DEFINED BY commitmentTypeIdentifier OPTIONAL }
/// </code>
/// </remarks>
public partial class CommitmentTypeQualifier : Asn1Encodable {
	private DerObjectIdentifier commitmentTypeIdentifier;

	private Asn1Encodable qualifier;

	/// <summary>Creates a new <c>CommitmentTypeQualifier</c> instance.</summary>
	/// <param name="commitmentTypeIdentifier">a <c>CommitmentTypeIdentifier</c> value</param>
	public CommitmentTypeQualifier(DerObjectIdentifier commitmentTypeIdentifier) : this(commitmentTypeIdentifier, null) {
	}

	/// <summary>Creates a new <c>CommitmentTypeQualifier</c> instance.</summary>
	/// <param name="commitmentTypeIdentifier">a <c>CommitmentTypeIdentifier</c> value</param>
	/// <param name="qualifier">the qualifier, defined by the above field.</param>
	public CommitmentTypeQualifier(DerObjectIdentifier commitmentTypeIdentifier, Asn1Encodable qualifier) {
		this.commitmentTypeIdentifier = commitmentTypeIdentifier;
		this.qualifier = qualifier;
	}

	/// <summary>Creates a new <c>CommitmentTypeQualifier</c> instance.</summary>
	/// <param name="as">
	/// <c>CommitmentTypeQualifier</c> structure
	/// encoded as an ASN1Sequence.
	/// </param>
	private CommitmentTypeQualifier(Asn1Sequence @as) {
		if (@as.Count < 1 || @as.Count > 2) {
			throw new System.ArgumentException("Bad sequence size: " + @as.Count);
		}
		commitmentTypeIdentifier = DerObjectIdentifier.GetInstance(@as.GetObjectAt(0));
		if (@as.Count > 1) {
			qualifier = @as.GetObjectAt(1);
		}
	}

	public static CommitmentTypeQualifier GetInstance(object @as) {
		if (@as is CommitmentTypeQualifier) {
			return (CommitmentTypeQualifier)@as;
		}
		else if (@as != null) {
			return new CommitmentTypeQualifier(Asn1Sequence.GetInstance(@as));
		}
		return null;
	}

	public virtual DerObjectIdentifier CommitmentTypeIdentifier {
		get {
			return commitmentTypeIdentifier;
		}
	}

	public virtual global::Org.BouncyCastle.Asn1.Asn1Object Qualifier {
		get {
			return (global::Org.BouncyCastle.Asn1.Asn1Object)(qualifier);
		}
	}

	/// <summary>Returns a DER-encodable representation of this instance.</summary>
	/// <returns>a <c>ASN1Primitive</c> value</returns>
	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector dev = new Asn1EncodableVector(2);
		dev.Add(commitmentTypeIdentifier);
		if (qualifier != null) {
			dev.Add(qualifier);
		}
		return new DerSequence(dev);
	}
}
