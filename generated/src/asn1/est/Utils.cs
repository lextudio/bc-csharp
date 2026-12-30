namespace Org.BouncyCastle.Asn1.Est;

using Org.BouncyCastle.Sharpen;

internal partial class Utils {
	internal static AttrOrOid[] Clone(AttrOrOid[] ids) {
		AttrOrOid[] tmp = new AttrOrOid[ids.Length];
		JavaSystem.Arraycopy(ids, 0, tmp, 0, ids.Length);
		return tmp;
	}
}
