using Org.BouncyCastle.Asn1;

namespace Org.BouncyCastle.Cms
{
    /// <summary>Content that has a CMS content type.</summary>
    public interface ICmsTypedData
        : ICmsProcessable
    {
        /// <summary>Gets the object identifier of the content type.</summary>
        DerObjectIdentifier ContentType { get; }
    }
}
