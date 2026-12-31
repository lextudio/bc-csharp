namespace Org.BouncyCastle.Asn1.X509;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;
using IAsn1String = Org.BouncyCastle.Asn1.IAsn1String;
using IBerTags = Org.BouncyCastle.Asn1.IBerTags;

/// <summary>Implementation of the RoleSyntax object as specified by the RFC3281.</summary>
/// <remarks>
/// <code>
/// RoleSyntax ::= SEQUENCE {
///                 roleAuthority  [0] GeneralNames OPTIONAL,
///                 roleName       [1] GeneralName
///           }
/// </code>
/// </remarks>
public partial class RoleSyntax : Asn1Encodable {
	private GeneralNames roleAuthority;

	private GeneralName roleName;

	/// <summary>RoleSyntax factory method.</summary>
	/// <param name="obj">
	/// the object used to construct an instance of <c>
	/// RoleSyntax</c>. It must be an instance of <c>RoleSyntax
	/// </c> or <c>ASN1Sequence</c>.
	/// </param>
	/// <returns>
	/// the instance of <c>RoleSyntax</c> built from the
	/// supplied object.
	/// </returns>
	/// <remarks>
	/// Throws <c>java.lang.IllegalArgumentException</c> if the object passed
	/// to the factory is not an instance of <c>RoleSyntax</c> or
	/// <c>ASN1Sequence</c>.
	/// </remarks>
	public static RoleSyntax GetInstance(object obj) {
		if (obj is RoleSyntax) {
			return (RoleSyntax)obj;
		}
		else if (obj != null) {
			return new RoleSyntax(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	/// <summary>Constructor.</summary>
	/// <param name="roleAuthority">the role authority of this RoleSyntax.</param>
	/// <param name="roleName">the role name of this RoleSyntax.</param>
	public RoleSyntax(GeneralNames roleAuthority, GeneralName roleName) {
		if (roleName == null || roleName.TagNo != GeneralName.UniformResourceIdentifier || ((IAsn1String)roleName.Name).String.Equals("")) {
			throw new System.ArgumentException("the role name MUST be non empty and MUST " + "use the URI option of GeneralName");
		}
		this.roleAuthority = roleAuthority;
		this.roleName = roleName;
	}

	/// <summary>
	/// Constructor. Invoking this constructor is the same as invoking
	/// <c>new RoleSyntax(null, roleName)</c>.
	/// </summary>
	/// <param name="roleName">the role name of this RoleSyntax.</param>
	public RoleSyntax(GeneralName roleName) : this(null, roleName) {
	}

	/// <summary>
	/// Utility constructor. Takes a <c>String</c> argument representing
	/// the role name, builds a <c>GeneralName</c> to hold the role name
	/// and calls the constructor that takes a <c>GeneralName</c>.
	/// </summary>
	public RoleSyntax(string roleName) : this(new GeneralName(GeneralName.UniformResourceIdentifier, (roleName == null) ? "" : roleName)) {
	}

	/// <summary>
	/// Constructor that builds an instance of <c>RoleSyntax</c> by
	/// extracting the encoded elements from the <c>ASN1Sequence</c>
	/// object supplied.
	/// </summary>
	/// <param name="seq">
	/// an instance of <c>ASN1Sequence</c> that holds
	/// the encoded elements used to build this <c>RoleSyntax</c>.
	/// </param>
	private RoleSyntax(Asn1Sequence seq) {
		if (seq.Count < 1 || seq.Count > 2) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
		int lastTagNo = -1;
		for (int i = 0; i != seq.Count; i++) {
			Asn1TaggedObject taggedObject = Asn1TaggedObject.GetInstance(seq.GetObjectAt(i), IBerTags.ContextSpecific);
			if (taggedObject.TagNo <= lastTagNo) {
				throw new System.ArgumentException("tag [" + taggedObject.TagNo + "] repeated or out of order");
			}
			lastTagNo = taggedObject.TagNo;
			switch (taggedObject.TagNo) {
			case 0:
				roleAuthority = GeneralNames.GetInstance(taggedObject, false);
				break;
			case 1:
				roleName = GeneralName.GetInstance(taggedObject, true);
				break;
			default:
				throw new System.ArgumentException("unknown tag");
			}
		}
	}

	/// <summary>Gets the role authority of this RoleSyntax.</summary>
	/// <returns>
	/// an instance of <c>GeneralNames</c> holding the
	/// role authority of this RoleSyntax.
	/// </returns>
	public virtual GeneralNames RoleAuthority {
		get {
			return this.roleAuthority;
		}
	}

	/// <summary>Gets the role name of this RoleSyntax.</summary>
	/// <returns>
	/// an instance of <c>GeneralName</c> holding the
	/// role name of this RoleSyntax.
	/// </returns>
	public virtual GeneralName RoleName {
		get {
			return this.roleName;
		}
	}

	/// <summary>Gets the role name as a <c>java.lang.String</c> object.</summary>
	/// <value>
	/// the role name of this RoleSyntax represented as a
	/// <c>java.lang.String</c> object.
	/// </value>
	public virtual string RoleNameAsString {
		get {
			IAsn1String str = (IAsn1String)this.roleName.Name;
			return str.String;
		}
	}

	/// <summary>Gets the role authority as a <c>String[]</c> object.</summary>
	/// <value>
	/// the role authority of this RoleSyntax represented as a
	/// <c>String[]</c> array.
	/// </value>
	public virtual string[] RoleAuthorityAsString {
		get {
			if (roleAuthority == null) {
				return new string[0];
			}
			GeneralName[] names = roleAuthority.Names;
			string[] namesString = new string[names.Length];
			for (int i = 0; i < names.Length; i++) {
				Asn1Encodable value = names[i].Name;
				if (value is IAsn1String) {
					namesString[i] = ((IAsn1String)value).String;
				}
				else {
					namesString[i] = value.ToString();
				}
			}
			return namesString;
		}
	}

	/// <summary>
	/// Implementation of the method <c>toASN1Object</c> as
	/// required by the superclass <c>ASN1Encodable</c>.
	/// </summary>
	/// <remarks>
	/// <code>
	/// RoleSyntax ::= SEQUENCE {
	///                 roleAuthority  [0] GeneralNames OPTIONAL,
	///                 roleName       [1] GeneralName
	///           }
	/// </code>
	/// </remarks>
	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(2);
		if (this.roleAuthority != null) {
			v.Add(new DerTaggedObject(false, 0, roleAuthority));
		}
		v.Add(new DerTaggedObject(true, 1, roleName));
		return new DerSequence(v);
	}

	public override string ToString() {
		StringBuilder buff = new StringBuilder("Name: " + this.RoleNameAsString + " - Auth: ");
		if (this.roleAuthority == null || roleAuthority.Names.Length == 0) {
			buff.Append("N/A");
		}
		else {
			string[] names = this.RoleAuthorityAsString;
			buff.Append('[').Append(names[0]);
			for (int i = 1; i < names.Length; i++) {
				buff.Append(", ").Append(names[i]);
			}
			buff.Append(']');
		}
		return buff.ToString();
	}
}
