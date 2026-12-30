namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;

public abstract partial class Asn1Type {
	internal readonly System.Type javaClass;

	internal Asn1Type(System.Type javaClass) {
		this.javaClass = javaClass;
	}

	internal System.Type GetJavaClass() {
		return javaClass;
	}

	public sealed override bool Equals(object that) {
		return (object)this == (object)that;
	}

	public sealed override int GetHashCode() {
		return base.GetHashCode();
	}
}
