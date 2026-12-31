namespace Org.BouncyCastle.Bcpg.OpenPgp.Api;

using Org.BouncyCastle.Sharpen;
using KeyIdentifier = Org.BouncyCastle.Bcpg.KeyIdentifier;

/// <summary>
/// Implementation of the <see cref="IOpenPgpKeyMaterialProvider{M}"/> which caches items in a <c>HashMap</c>.
/// It allows to provide key or certificates dynamically via a <c>callback</c> that can be set using
/// <see cref="OpenPgpKeyMaterialPool{M}.SetMissingItemCallback"/>.
/// Results from this callback are automatically cached for later access. This behavior can be adjusted via
/// <see cref="OpenPgpKeyMaterialPool{M}.SetCacheResultsFromCallback"/>.
/// </summary>
/// <typeparam name="M"><see cref="OpenPgpCertificate"/> or <see cref="OpenPgpKey"/></typeparam>
public abstract partial class OpenPgpKeyMaterialPool<M> : IOpenPgpKeyMaterialProvider<M> where M : OpenPgpCertificate {
	internal readonly Map<KeyIdentifier, M> pool = new HashMap<KeyIdentifier, M>();

	internal IOpenPgpKeyMaterialProvider<M> callback = null;

	internal bool cacheResultsFromCallback = true;

	/// <summary>Create an empty pool.</summary>
	public OpenPgpKeyMaterialPool() {
	}

	/// <summary>Create a pool from the single provided item.</summary>
	/// <param name="item">item</param>
	public OpenPgpKeyMaterialPool(M item) {
		AddItem(item);
	}

	/// <summary>Create a pool and initialize its contents with the provided collection of items.</summary>
	/// <param name="items">collection of keys or certificates</param>
	public OpenPgpKeyMaterialPool(Collection<M> items) {
		foreach (M item in items) {
			AddItem(item);
		}
	}

	/// <summary>
	/// Set a callback that gets fired whenever an item is requested, which is not found in the pool.
	/// </summary>
	/// <param name="callback">callback</param>
	/// <returns>this</returns>
	public virtual OpenPgpKeyMaterialPool<M> SetMissingItemCallback(IOpenPgpKeyMaterialProvider<M> callback) {
		if (callback == null) {
			throw new System.ArgumentNullException();
		}
		this.callback = callback;
		return this;
	}

	/// <summary>
	/// Decide, whether the implementation should add <see cref="OpenPgpCertificate">certificates</see> returned by
	/// <c>callback</c> to the pool of cached certificates.
	/// </summary>
	/// <param name="cacheResults">if true, cache certificates from callback</param>
	/// <returns>this</returns>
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

	/// <summary>
	/// Add a certificate to the pool.
	/// Note: If multiple items share the same subkey material, adding an item might overwrite the reference to
	/// another item for that subkey.
	/// </summary>
	/// <param name="item">OpenPGP key or certificate that shall be added into the pool</param>
	/// <returns>this</returns>
	public virtual OpenPgpKeyMaterialPool<M> AddItem(M item) {
		if (item != null) {
			for (Iterator<KeyIdentifier> it = item.AllKeyIdentifiers.Iterator(); it.HasNext(); ) {
				pool.Put(it.Next(), item);
			}
		}
		return this;
	}

	/// <summary>Return all items from the pool.</summary>
	/// <value>all items</value>
	public virtual Collection<M> AllItems {
		get {
			Set<M> distinct = new HashSet<M>(pool.Values());
			return new ArrayList<M>(distinct);
		}
	}
}

public static partial class OpenPgpKeyMaterialPool {
	/// <summary>
	/// Implementation of <see cref="OpenPgpKeyMaterialPool{M}"/> tailored to provide <see cref="OpenPgpKey">OpenPGPKeys</see>.
	/// </summary>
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

	/// <summary>
	/// Implementation of <see cref="OpenPgpKeyMaterialPool{M}"/> tailored to providing
	/// <see cref="OpenPgpCertificate">OpenPGPCertificates</see>.
	/// </summary>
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
