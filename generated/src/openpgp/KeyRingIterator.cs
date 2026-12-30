namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;

internal partial class KeyRingIterator<T> : Iterator<T> {
	internal readonly Iterator<long?> iterator;

	internal readonly Map<long?, T> rings;

	internal KeyRingIterator(List<long?> ids, Map<long?, T> rings) {
		this.iterator = ids.Iterator();
		this.rings = rings;
	}

	public virtual bool HasNext() {
		return iterator.HasNext();
	}

	public virtual T Next() {
		return rings.Get(iterator.Next());
	}

	public virtual void Remove() {
		throw new System.NotSupportedException("remove not available");
	}
}
