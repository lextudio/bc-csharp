namespace Org.BouncyCastle.Asn1.X509;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/*
 * Targets structure used in target information extension for attribute
 * certificates from RFC 3281.
 *
 * <pre>
 *            Targets ::= SEQUENCE OF Target
 *
 *            Target  ::= CHOICE {
 *              targetName          [0] GeneralName,
 *              targetGroup         [1] GeneralName,
 *              targetCert          [2] TargetCert
 *            }
 *
 *            TargetCert  ::= SEQUENCE {
 *              targetCertificate    IssuerSerial,
 *              targetName           GeneralName OPTIONAL,
 *              certDigestInfo       ObjectDigestInfo OPTIONAL
 *            }
 * </pre>
 *
 * @see org.bouncycastle.asn1.x509.Target
 * @see org.bouncycastle.asn1.x509.TargetInformation
 */
public partial class Targets : Asn1Encodable {
	private Asn1Sequence targets;

	/*
	 * Creates an instance of a Targets from the given object.
	 * <p>
	 * <code>obj</code> can be a Targets or a {@link ASN1Sequence}
	 *
	 * @param obj The object.
	 * @return A Targets instance.
	 * @throws IllegalArgumentException if the given object cannot be
	 *             interpreted as Target.
	 */
	public static Targets GetInstance(object obj) {
		if (obj is Targets) {
			return (Targets)obj;
		}
		else if (obj != null) {
			return new Targets(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	/*
	 * Constructor from ASN1Sequence.
	 *
	 * @param targets The ASN.1 SEQUENCE.
	 * @throws IllegalArgumentException if the contents of the sequence are
	 *             invalid.
	 */
	private Targets(Asn1Sequence targets) {
		this.targets = targets;
	}

	/*
	 * Constructor from given targets.
	 * <p>
	 * The vector is copied.
	 *
	 * @param targets A <code>Vector</code> of {@link Target}s.
	 * @see Target
	 * @throws IllegalArgumentException if the vector contains not only Targets.
	 */
	public Targets(Target[] targets) {
		this.targets = new DerSequence(targets);
	}

	/*
	 * Returns the targets in a <code>Vector</code>.
	 * <p>
	 * The vector is cloned before it is returned.
	 *
	 * @return Returns the targets.
	 */
	public virtual Target[] GetTargets() {
		Target[] targs = new Target[targets.Count];
		int count = 0;
		for (Enumeration<object> e = targets.GetObjects(); e.HasMoreElements(); ) {
			targs[count++] = Target.GetInstance(e.NextElement());
		}
		return targs;
	}

	/*
	 * Produce an object suitable for an ASN1OutputStream.
	 *
	 * Returns:
	 *
	 * <pre>
	 *            Targets ::= SEQUENCE OF Target
	 * </pre>
	 *
	 * @return a ASN1Primitive
	 */
	public override Asn1Object ToAsn1Object() {
		return targets;
	}
}
