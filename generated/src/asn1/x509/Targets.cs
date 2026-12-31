namespace Org.BouncyCastle.Asn1.X509;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/// <summary>
/// Targets structure used in target information extension for attribute
/// certificates from RFC 3281.
/// </summary>
/// <seealso cref="Target"/>
/// <seealso cref="TargetInformation"/>
/// <remarks>
/// <code>
///            Targets ::= SEQUENCE OF Target
///
///            Target  ::= CHOICE {
///              targetName          [0] GeneralName,
///              targetGroup         [1] GeneralName,
///              targetCert          [2] TargetCert
///            }
///
///            TargetCert  ::= SEQUENCE {
///              targetCertificate    IssuerSerial,
///              targetName           GeneralName OPTIONAL,
///              certDigestInfo       ObjectDigestInfo OPTIONAL
///            }
/// </code>
/// </remarks>
public partial class Targets : Asn1Encodable {
	private Asn1Sequence targets;

	/// <summary>Creates an instance of a Targets from the given object.</summary>
	/// <param name="obj">The object.</param>
	/// <returns>A Targets instance.</returns>
	/// <remarks>
	/// <para>
	/// <c>obj</c> can be a Targets or a <see cref="Asn1Sequence"/></para><para>Throws <c>IllegalArgumentException</c> if the given object cannot be
	///             interpreted as Target.</para>
	/// </remarks>
	public static Targets GetInstance(object obj) {
		if (obj is Targets) {
			return (Targets)obj;
		}
		else if (obj != null) {
			return new Targets(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	/// <summary>Constructor from ASN1Sequence.</summary>
	/// <param name="targets">The ASN.1 SEQUENCE.</param>
	/// <remarks>
	/// Throws <c>IllegalArgumentException</c> if the contents of the sequence are
	///             invalid.
	/// </remarks>
	private Targets(Asn1Sequence targets) {
		this.targets = targets;
	}

	/// <summary>Constructor from given targets.</summary>
	/// <param name="targets">A <c>Vector</c> of <see cref="Target"/>s.</param>
	/// <seealso cref="Target"/>
	/// <remarks>
	/// <para>
	/// The vector is copied.</para><para>Throws <c>IllegalArgumentException</c> if the vector contains not only Targets.</para>
	/// </remarks>
	public Targets(Target[] targets) {
		this.targets = new DerSequence(targets);
	}

	/// <summary>Returns the targets in a <c>Vector</c>.</summary>
	/// <returns>Returns the targets.</returns>
	/// <remarks>The vector is cloned before it is returned.</remarks>
	public virtual Target[] GetTargets() {
		Target[] targs = new Target[targets.Count];
		int count = 0;
		for (Enumeration<object> e = targets.Objects; e.HasMoreElements(); ) {
			targs[count++] = Target.GetInstance(e.NextElement());
		}
		return targs;
	}

	/// <summary>
	/// Produce an object suitable for an ASN1OutputStream.
	///
	/// Returns:
	/// </summary>
	/// <returns>a ASN1Primitive</returns>
	/// <remarks>
	/// <code>
	///            Targets ::= SEQUENCE OF Target
	/// </code>
	/// </remarks>
	public override Asn1Object ToAsn1Object() {
		return targets;
	}
}
