namespace Org.BouncyCastle.Bcpg.OpenPgp.Api;

using Org.BouncyCastle.Sharpen;
using KeyIdentifier = Org.BouncyCastle.Bcpg.KeyIdentifier;

/*
 * Implementation of the {@link OpenPGPKeyMaterialProvider} which caches items in a {@link HashMap}.
 * It allows to provide key or certificates dynamically via a {@link #callback} that can be set using
 * {@link #setMissingItemCallback(OpenPGPKeyMaterialProvider)}.
 * Results from this callback are automatically cached for later access. This behavior can be adjusted via
 * {@link #setCacheResultsFromCallback(boolean)}.
 *
 * @param <M> {@link OpenPGPCertificate} or {@link OpenPGPKey}
 */
public abstract partial class OpenPgpKeyMaterialPool<M> : IOpenPgpKeyMaterialProvider<M> where M : OpenPgpCertificate {
	internal readonly Map<KeyIdentifier, M> pool = new HashMap<KeyIdentifier, M>();

	internal IOpenPgpKeyMaterialProvider<M> callback = null;

	internal bool cacheResultsFromCallback = true;

	/*
	 * Create an empty pool.
	 */
	public OpenPgpKeyMaterialPool() {
	}

	/*
	 * Create a pool from the single provided item.
	 * @param item item
	 */
	public OpenPgpKeyMaterialPool(M item) {
		AddItem(item);
	}

	/*
	 * Create a pool and initialize its contents with the provided collection of items.
	 * @param items collection of keys or certificates
	 */
	public OpenPgpKeyMaterialPool(Collection<M> items) {
		foreach (M item in items) {
			AddItem(item);
		}
	}

	/*
	 * Set a callback that gets fired whenever an item is requested, which is not found in the pool.
	 *
	 * @param callback callback
	 * @return this
	 */
	public virtual OpenPgpKeyMaterialPool<M> SetMissingItemCallback(IOpenPgpKeyMaterialProvider<M> callback) {
		if (callback == null) {
			throw new System.ArgumentNullException();
		}
		this.callback = callback;
		return this;
	}

	/*
	 * Decide, whether the implementation should add {@link OpenPGPCertificate certificates} returned by
	 * {@link #callback} to the pool of cached certificates.
	 *
	 * @param cacheResults if true, cache certificates from callback
	 * @return this
	 */
	public virtual OpenPgpKeyMaterialPool<M> SetCacheResultsFromCallback(bool cacheResults) {
		this.cacheResultsFromCallback = cacheResults;
		return this;
	}

	public virtual M Provide(KeyIdentifier componentKeyIdentifier) {
		M result = pool.Get(componentKeyIdentifier);
		if (result == null && callback != null) {
			// dynamically request certificate or key from callback
			result = callback.Provide(componentKeyIdentifier);
			if (cacheResultsFromCallback) {
				AddItem(result);
			}
		}
		return result;
	}

	/*
	 * Add a certificate to the pool.
	 * Note: If multiple items share the same subkey material, adding an item might overwrite the reference to
	 * another item for that subkey.
	 *
	 * @param item OpenPGP key or certificate that shall be added into the pool
	 * @return this
	 */
	public virtual OpenPgpKeyMaterialPool<M> AddItem(M item) {
		if (item != null) {
			for (Iterator<KeyIdentifier> it = item.GetAllKeyIdentifiers().Iterator(); it.HasNext(); ) {
				pool.Put(it.Next(), item);
			}
		}
		return this;
	}

	/*
	 * Return all items from the pool.
	 * @return all items
	 */
	public virtual Collection<M> GetAllItems() {
		Set<M> distinct = new HashSet<M>(pool.Values());
		return new ArrayList<M>(distinct);
	}
}

public static partial class OpenPgpKeyMaterialPool {
	/*
	 * Implementation of {@link OpenPGPKeyMaterialPool} tailored to provide {@link OpenPGPKey OpenPGPKeys}.
	 */
	public partial class OpenPgpKeyPool : OpenPgpKeyMaterialPool<OpenPgpKey>, IOpenPgpKeyMaterialProvider.IOpenPgpKeyProvider {
		public OpenPgpKeyPool() {
		}

		public OpenPgpKeyPool(Collection<OpenPgpKey> items) : base(items) {
		}

		public override OpenPgpKeyMaterialPool.OpenPgpKeyPool SetMissingItemCallback(IOpenPgpKeyMaterialProvider<OpenPgpKey> callback) {
			base.SetMissingItemCallback(callback);
			return this;
		}

		public override OpenPgpKeyMaterialPool.OpenPgpKeyPool SetCacheResultsFromCallback(bool cacheResults) {
			base.SetCacheResultsFromCallback(cacheResults);
			return this;
		}

		public override OpenPgpKeyMaterialPool.OpenPgpKeyPool AddItem(OpenPgpKey item) {
			base.AddItem(item);
			return this;
		}
	}

	/*
	 * Implementation of {@link OpenPGPKeyMaterialPool} tailored to providing
	 * {@link OpenPGPCertificate OpenPGPCertificates}.
	 */
	public partial class OpenPgpCertificatePool : OpenPgpKeyMaterialPool<OpenPgpCertificate>, IOpenPgpKeyMaterialProvider.IOpenPgpCertificateProvider {
		public OpenPgpCertificatePool() {
		}

		public OpenPgpCertificatePool(Collection<OpenPgpCertificate> items) : base(items) {
		}

		public override OpenPgpKeyMaterialPool.OpenPgpCertificatePool SetMissingItemCallback(IOpenPgpKeyMaterialProvider<OpenPgpCertificate> callback) {
			base.SetMissingItemCallback(callback);
			return this;
		}

		public override OpenPgpKeyMaterialPool.OpenPgpCertificatePool SetCacheResultsFromCallback(bool cacheResults) {
			base.SetCacheResultsFromCallback(cacheResults);
			return this;
		}

		public override OpenPgpKeyMaterialPool.OpenPgpCertificatePool AddItem(OpenPgpCertificate item) {
			base.AddItem(item);
			return this;
		}
	}
}
