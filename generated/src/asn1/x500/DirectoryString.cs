namespace Org.BouncyCastle.Asn1.X500;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1PrintableString = Org.BouncyCastle.Asn1.Asn1PrintableString;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using Asn1UniversalString = Org.BouncyCastle.Asn1.Asn1UniversalString;
using Asn1Utilities = Org.BouncyCastle.Asn1.Asn1Utilities;
using Asn1bmpString = Org.BouncyCastle.Asn1.Asn1bmpString;
using Asn1t61String = Org.BouncyCastle.Asn1.Asn1t61String;
using Asn1utf8String = Org.BouncyCastle.Asn1.Asn1utf8String;
using DerUtf8String = Org.BouncyCastle.Asn1.DerUtf8String;
using IAsn1Choice = Org.BouncyCastle.Asn1.IAsn1Choice;
using IAsn1String = Org.BouncyCastle.Asn1.IAsn1String;

/// <summary>The DirectoryString CHOICE object.</summary>
public partial class DirectoryString : Asn1Encodable, IAsn1Choice, IAsn1String {
	private IAsn1String @string;

	public static DirectoryString GetInstance(object o) {
		if (o == null || o is DirectoryString) {
			return (DirectoryString)o;
		}
		if (o is Asn1t61String) {
			return new DirectoryString((Asn1t61String)o);
		}
		if (o is Asn1PrintableString) {
			return new DirectoryString((Asn1PrintableString)o);
		}
		if (o is Asn1UniversalString) {
			return new DirectoryString((Asn1UniversalString)o);
		}
		if (o is Asn1utf8String) {
			return new DirectoryString((Asn1utf8String)o);
		}
		if (o is Asn1bmpString) {
			return new DirectoryString((Asn1bmpString)o);
		}
		throw new System.ArgumentException("illegal object in getInstance: " + o.GetType().GetName());
	}

	public static DirectoryString GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) {
		return GetInstance(Asn1Utilities.GetInstanceChoiceBaseObject(taggedObject, declaredExplicit, "DirectoryString"));
	}

	public static DirectoryString GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) {
		return GetInstance(Asn1Utilities.GetTaggedChoiceBaseObject(taggedObject, declaredExplicit, "DirectoryString"));
	}

	private DirectoryString(Asn1t61String @string) {
		this.@string = @string;
	}

	private DirectoryString(Asn1PrintableString @string) {
		this.@string = @string;
	}

	private DirectoryString(Asn1UniversalString @string) {
		this.@string = @string;
	}

	private DirectoryString(Asn1utf8String @string) {
		this.@string = @string;
	}

	private DirectoryString(Asn1bmpString @string) {
		this.@string = @string;
	}

	public DirectoryString(string @string) {
		this.@string = new DerUtf8String(@string);
	}

	public virtual string String {
		get {
			return @string.String;
		}
	}

	public override string ToString() {
		return @string.String;
	}

	/// <summary>
	/// <code>
	///  DirectoryString ::= CHOICE {
	///    teletexString               TeletexString (SIZE (1..MAX)),
	///    printableString             PrintableString (SIZE (1..MAX)),
	///    universalString             UniversalString (SIZE (1..MAX)),
	///    utf8String                  UTF8String (SIZE (1..MAX)),
	///    bmpString                   BMPString (SIZE (1..MAX))  }
	/// </code>
	/// </summary>
	public override Asn1Object ToAsn1Object() {
		return ((Asn1Encodable)@string).ToAsn1Object();
	}
}
