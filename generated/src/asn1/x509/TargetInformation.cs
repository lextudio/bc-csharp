namespace Org.BouncyCastle.Asn1.X509;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/*
 * Target information extension for attributes certificates according to RFC
 * 3281.
 *
 * <pre>
 *           SEQUENCE OF Targets
 * </pre>
 *
 */
public partial class TargetInformation : Asn1Encodable {
	private Asn1Sequence targets;

	/*
	 * Creates an instance of a TargetInformation from the given object.
	 * <p>
	 * <code>obj</code> can be a TargetInformation or a {@link ASN1Sequence}
	 *
	 * @param obj The object.
	 * @return A TargetInformation instance.
	 * @throws IllegalArgumentException if the given object cannot be
	 *             interpreted as TargetInformation.
	 */
	public static TargetInformation GetInstance(object obj) {
		if (obj is TargetInformation) {
			return (TargetInformation)obj;
		}
		else if (obj != null) {
			return new TargetInformation(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	/*
	 * Constructor from a ASN1Sequence.
	 *
	 * @param seq The ASN1Sequence.
	 * @throws IllegalArgumentException if the sequence does not contain
	 *             correctly encoded Targets elements.
	 */
	private TargetInformation(Asn1Sequence seq) {
		targets = seq;
	}

	/*
	 * Constructs a target information from a single targets element.
	 * According to RFC 3281 only one targets element must be produced.
	 *
	 * @param targets A Targets instance.
	 */
	public TargetInformation(Targets targets) {
		this.targets = new DerSequence(targets);
	}

	/*
	 * According to RFC 3281 only one targets element must be produced. If
	 * multiple targets are given they must be merged in
	 * into one targets element.
	 *
	 * @param targets An array with {@link Targets}.
	 */
	public TargetInformation(Target[] targets) : this(new Targets(targets)) {
	}

	/*
	 * Returns the targets in this target information extension.
	 *
	 * @return Returns the targets.
	 */
	public virtual Targets[] GetTargetsObjects() {
		Targets[] copy = new Targets[targets.Count];
		int count = 0;
		for (Enumeration<object> e = targets.GetObjects(); e.HasMoreElements(); ) {
			copy[count++] = Targets.GetInstance(e.NextElement());
		}
		return copy;
	}

	/*
	 * Produce an object suitable for an ASN1OutputStream.
	 *
	 * Returns:
	 *
	 * <pre>
	 *          SEQUENCE OF Targets
	 * </pre>
	 *
	 * <p>
	 * According to RFC 3281 only one targets element must be produced. If
	 * multiple targets are given in the constructor they are merged into one
	 * targets element. If this was produced from a
	 * {@link org.bouncycastle.asn1.ASN1Sequence} the encoding is kept.
	 *
	 * @return a ASN1Primitive
	 */
	public override Asn1Object ToAsn1Object() {
		return targets;
	}
}
