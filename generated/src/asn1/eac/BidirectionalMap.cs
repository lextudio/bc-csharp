namespace Org.BouncyCastle.Asn1.Eac;

using Org.BouncyCastle.Sharpen;

public partial class BidirectionalMap : Hashtable<object, object> {
	internal Hashtable<object, object> reverseMap = new Hashtable<object, object>();

	public virtual object GetReverse(object o) {
		return reverseMap.Get(o);
	}

	public override object Put(object key, object o) {
		reverseMap.Put(o, key);
		return base.Put(key, o);
	}
}
