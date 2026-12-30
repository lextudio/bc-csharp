using System;

namespace Org.BouncyCastle.Asn1.Cms
{
    partial class ContentInfo
    {

        /// <summary>Return an <see cref="ContentInfo"/> from the given element, if it is one.</summary>
        /// <param name="element">The element.</param>
        /// <returns>The <see cref="ContentInfo"/>, or null if <paramref name="element"/> is of another type.</returns>
        /// <exception cref="ArgumentNullException"><paramref name="element"/> is null.</exception>
        public static ContentInfo GetOptional(Asn1Encodable element)
        {
            if (element == null)
                throw new ArgumentNullException(nameof(element));

            if (element is ContentInfo contentInfo)
                return contentInfo;

            Asn1Sequence asn1Sequence = Asn1Sequence.GetOptional(element);
            if (asn1Sequence != null)
                return new ContentInfo(asn1Sequence);

            return null;
        }
    }
}
