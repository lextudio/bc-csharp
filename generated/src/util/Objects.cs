namespace Org.BouncyCastle.Utilities;

using Org.BouncyCastle.Sharpen;

public partial class Objects {
	public static bool AreEqual(object a, object b) {
		return a == b || (null != a && null != b && a.Equals(b));
	}

	public static string GetClassName(object obj) {
		return GetClassName(obj == null ? null : obj.GetType());
	}

	public static string GetClassName(System.Type clazz) {
		return clazz == null ? "null" : clazz.GetName();
	}

	public static int HashCode(object obj) {
		return null == obj ? 0 : obj.GetHashCode();
	}
}
