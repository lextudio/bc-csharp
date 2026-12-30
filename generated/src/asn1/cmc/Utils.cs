namespace Org.BouncyCastle.Asn1.Cmc;

using Org.BouncyCastle.Sharpen;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Extension = Org.BouncyCastle.Asn1.X509.Extension;

internal partial class Utils {
	internal static BodyPartID[] ToBodyPartIDArray(Asn1Sequence bodyPartIDs) {
		BodyPartID[] ids = new BodyPartID[bodyPartIDs.Count];
		for (int i = 0; i != bodyPartIDs.Count; i++) {
			ids[i] = BodyPartID.GetInstance(bodyPartIDs.GetObjectAt(i));
		}
		return ids;
	}

	internal static BodyPartID[] Clone(BodyPartID[] ids) {
		BodyPartID[] tmp = new BodyPartID[ids.Length];
		JavaSystem.Arraycopy(ids, 0, tmp, 0, ids.Length);
		return tmp;
	}

	internal static Extension[] Clone(Extension[] ids) {
		Extension[] tmp = new Extension[ids.Length];
		JavaSystem.Arraycopy(ids, 0, tmp, 0, ids.Length);
		return tmp;
	}
}
