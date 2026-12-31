namespace Org.BouncyCastle.Asn1.X509;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/// <summary>
/// Target information extension for attributes certificates according to RFC
/// 3281.
/// </summary>
/// <remarks>
/// <code>
///           SEQUENCE OF Targets
/// </code>
/// </remarks>
public partial class TargetInformation : Asn1Encodable {
	private Asn1Sequence targets;

	/// <summary>Creates an instance of a TargetInformation from the given object.</summary>
	/// <param name="obj">The object.</param>
	/// <returns>A TargetInformation instance.</returns>
	/// <remarks>
	/// <para>
	/// <c>obj</c> can be a TargetInformation or a <see cref="Asn1Sequence"/></para><para>Throws <c>IllegalArgumentException</c> if the given object cannot be
	///             interpreted as TargetInformation.</para>
	/// </remarks>
	public static TargetInformation GetInstance(object obj) {
		if (obj is TargetInformation) {
			return (TargetInformation)obj;
		}
		else if (obj != null) {
			return new TargetInformation(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	/// <summary>Constructor from a ASN1Sequence.</summary>
	/// <param name="seq">The ASN1Sequence.</param>
	/// <remarks>
	/// Throws <c>IllegalArgumentException</c> if the sequence does not contain
	///             correctly encoded Targets elements.
	/// </remarks>
	private TargetInformation(Asn1Sequence seq) {
		targets = seq;
	}

	/// <summary>
	/// Constructs a target information from a single targets element.
	/// According to RFC 3281 only one targets element must be produced.
	/// </summary>
	/// <param name="targets">A Targets instance.</param>
	public TargetInformation(Targets targets) {
		this.targets = new DerSequence(targets);
	}

	/// <summary>
	/// According to RFC 3281 only one targets element must be produced. If
	/// multiple targets are given they must be merged in
	/// into one targets element.
	/// </summary>
	/// <param name="targets">An array with <see cref="Targets"/>.</param>
	public TargetInformation(Target[] targets) : this(new Targets(targets)) {
	}

	/// <summary>Returns the targets in this target information extension.</summary>
	/// <value>Returns the targets.</value>
	public virtual Targets[] TargetsObjects {
		get {
			Targets[] copy = new Targets[targets.Count];
			int count = 0;
			for (Enumeration<object> e = targets.Objects; e.HasMoreElements(); ) {
				copy[count++] = Targets.GetInstance(e.NextElement());
			}
			return copy;
		}
	}

	/// <summary>
	/// Produce an object suitable for an ASN1OutputStream.
	///
	/// Returns:
	/// </summary>
	/// <returns>a ASN1Primitive</returns>
	/// <remarks>
	/// <code>
	///          SEQUENCE OF Targets
	/// </code>
	///
	/// <para>
	/// According to RFC 3281 only one targets element must be produced. If
	/// multiple targets are given in the constructor they are merged into one
	/// targets element. If this was produced from a
	/// <see cref="Asn1Sequence"/> the encoding is kept.</para>
	/// </remarks>
	public override Asn1Object ToAsn1Object() {
		return targets;
	}
}
