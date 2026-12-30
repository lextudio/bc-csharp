using System;
using System.IO;

using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Asn1
{
    partial class DerExternal
    {

        /// <summary>Return an <see cref="DerExternal"/> from the given element, if it is one.</summary>
        /// <param name="element">The element.</param>
        /// <returns>The <see cref="DerExternal"/>, or null if <paramref name="element"/> is of another type.</returns>
        /// <exception cref="ArgumentNullException"><paramref name="element"/> is null.</exception>
        public static DerExternal GetOptional(Asn1Encodable element)
        {
            if (element == null)
                throw new ArgumentNullException(nameof(element));

            if (element is DerExternal existing)
                return existing;

            return null;
        }

        private static int CheckEncoding(int encoding)
        {
            if (encoding < 0 || encoding > 2)
                throw new InvalidOperationException("invalid encoding value: " + encoding);

            return encoding;
        }

        private static Asn1Object GetExternalContent(Asn1TaggedObject externalData)
        {
            Asn1Utilities.CheckContextTagClass(externalData);

            switch (externalData.TagNo)
            {
            case 0:
                return externalData.GetExplicitBaseObject().ToAsn1Object();
            case 1:
                return Asn1OctetString.GetTagged(externalData, false);
            case 2:
                return DerBitString.GetTagged(externalData, false);
            default:
                throw new ArgumentException("unknown tag: " + Asn1Utilities.GetTagText(externalData),
                    nameof(externalData));
            }
        }

        private static Asn1Object GetObjFromSequence(Asn1Sequence sequence, int index)
        {
            if (sequence.Count <= index)
                throw new ArgumentException("too few objects in input sequence", nameof(sequence));

            return sequence[index].ToAsn1Object();
        }
    }
}
