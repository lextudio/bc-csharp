namespace Org.BouncyCastle.Asn1.X509;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;
using IAsn1Choice = Org.BouncyCastle.Asn1.IAsn1Choice;

/*
 * Target structure used in target information extension for attribute
 * certificates from RFC 3281.
 *
 * <pre>
 *     Target  ::= CHOICE {
 *       targetName          [0] GeneralName,
 *       targetGroup         [1] GeneralName,
 *       targetCert          [2] TargetCert
 *     }
 * </pre>
 *
 * <p>
 * The targetCert field is currently not supported and must not be used
 * according to RFC 3281.
 */
public partial class Target : Asn1Encodable, IAsn1Choice {
	public const int targetName = 0;

	public const int targetGroup = 1;

	private GeneralName targName;

	private GeneralName targGroup;

	/*
	 * Creates an instance of a Target from the given object.
	 * <p>
	 * <code>obj</code> can be a Target or a {@link ASN1TaggedObject}
	 *
	 * @param obj The object.
	 * @return A Target instance.
	 * @throws IllegalArgumentException if the given object cannot be
	 *             interpreted as Target.
	 */
	public static Target GetInstance(object obj) {
		if (obj == null || obj is Target) {
			return (Target)obj;
		}
		else if (obj is Asn1TaggedObject) {
			return new Target((Asn1TaggedObject)obj);
		}
		throw new System.ArgumentException("unknown object in factory: " + obj.GetType());
	}

	/*
	 * Constructor from ASN1TaggedObject.
	 *
	 * @param tagObj The tagged object.
	 * @throws IllegalArgumentException if the encoding is wrong.
	 */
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

	/*
	 * Constructor from given details.
	 * <p>
	 * Exactly one of the parameters must be not <code>null</code>.
	 *
	 * @param type the choice type to apply to the name.
	 * @param name the general name.
	 * @throws IllegalArgumentException if type is invalid.
	 */
	public Target(int type, GeneralName name) : this(new DerTaggedObject(type, name)) {
	}

	/*
	 * @return Returns the targetGroup.
	 */
	public virtual GeneralName TargetGroup {
		get {
			return targGroup;
		}
	}

	/*
	 * @return Returns the targetName.
	 */
	public virtual GeneralName TargetName {
		get {
			return targName;
		}
	}

	/*
	 * Produce an object suitable for an ASN1OutputStream.
	 *
	 * Returns:
	 *
	 * <pre>
	 *     Target  ::= CHOICE {
	 *       targetName          [0] GeneralName,
	 *       targetGroup         [1] GeneralName,
	 *       targetCert          [2] TargetCert
	 *     }
	 * </pre>
	 *
	 * @return a ASN1Primitive
	 */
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
