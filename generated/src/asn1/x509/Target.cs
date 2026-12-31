namespace Org.BouncyCastle.Asn1.X509;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;
using IAsn1Choice = Org.BouncyCastle.Asn1.IAsn1Choice;

/// <summary>
/// Target structure used in target information extension for attribute
/// certificates from RFC 3281.
/// </summary>
/// <remarks>
/// <code>
///     Target  ::= CHOICE {
///       targetName          [0] GeneralName,
///       targetGroup         [1] GeneralName,
///       targetCert          [2] TargetCert
///     }
/// </code>
///
/// <para>
/// The targetCert field is currently not supported and must not be used
/// according to RFC 3281.</para>
/// </remarks>
public partial class Target : Asn1Encodable, IAsn1Choice {
	public const int targetName = 0;

	public const int targetGroup = 1;

	private GeneralName targName;

	private GeneralName targGroup;

	/// <summary>Creates an instance of a Target from the given object.</summary>
	/// <param name="obj">The object.</param>
	/// <returns>A Target instance.</returns>
	/// <remarks>
	/// <para>
	/// <c>obj</c> can be a Target or a <see cref="Asn1TaggedObject"/></para><para>Throws <c>IllegalArgumentException</c> if the given object cannot be
	///             interpreted as Target.</para>
	/// </remarks>
	public static Target GetInstance(object obj) {
		if (obj == null || obj is Target) {
			return (Target)obj;
		}
		else if (obj is Asn1TaggedObject) {
			return new Target((Asn1TaggedObject)obj);
		}
		throw new System.ArgumentException("unknown object in factory: " + obj.GetType());
	}

	/// <summary>Constructor from ASN1TaggedObject.</summary>
	/// <param name="tagObj">The tagged object.</param>
	/// <remarks>Throws <c>IllegalArgumentException</c> if the encoding is wrong.</remarks>
	private Target(Asn1TaggedObject tagObj) {
		switch (tagObj.TagNo) {
		case targetName:
			// GeneralName is already a choice so explicit
			targName = GeneralName.GetInstance(tagObj, true);
			break;
		case targetGroup:
			targGroup = GeneralName.GetInstance(tagObj, true);
			break;
		default:
			throw new System.ArgumentException("unknown tag: " + tagObj.TagNo);
		}
	}

	/// <summary>Constructor from given details.</summary>
	/// <param name="type">the choice type to apply to the name.</param>
	/// <param name="name">the general name.</param>
	/// <remarks>
	/// <para>
	/// Exactly one of the parameters must be not <c>null</c>.</para><para>Throws <c>IllegalArgumentException</c> if type is invalid.</para>
	/// </remarks>
	public Target(int type, GeneralName name) : this(new DerTaggedObject(type, name)) {
	}

	/// <returns>Returns the targetGroup.</returns>
	public virtual GeneralName TargetGroup {
		get {
			return targGroup;
		}
	}

	/// <returns>Returns the targetName.</returns>
	public virtual GeneralName TargetName {
		get {
			return targName;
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
	///     Target  ::= CHOICE {
	///       targetName          [0] GeneralName,
	///       targetGroup         [1] GeneralName,
	///       targetCert          [2] TargetCert
	///     }
	/// </code>
	/// </remarks>
	public override Asn1Object ToAsn1Object() {
		// GeneralName is a choice already so most be explicitly tagged
		if (targName != null) {
			return new DerTaggedObject(true, 0, targName);
		}
		else {
			return new DerTaggedObject(true, 1, targGroup);
		}
	}
}
