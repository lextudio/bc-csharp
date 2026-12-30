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

        private static bool IsDLContent(Asn1Encodable content)
        {
            if (content == null)
                return true;

            var asn1Object = content.ToAsn1Object();

            return IsDLOctetString(asn1Object)
                || IsDLSequence(asn1Object);
        }

        private static bool IsDLOctetString(Asn1Object asn1Object) =>
            asn1Object.GetType().IsAssignableFrom(typeof(DerOctetString));

        private static bool IsDLSequence(Asn1Object asn1Object) =>
            asn1Object.GetType().IsAssignableFrom(typeof(DLSequence));
    }
}
