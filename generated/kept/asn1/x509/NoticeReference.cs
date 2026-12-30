using System;
using System.Collections.Generic;

using Org.BouncyCastle.Math;

namespace Org.BouncyCastle.Asn1.X509
{
    partial class NoticeReference
    {

        /// <summary>Return an <see cref="NoticeReference"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="NoticeReference"/>.</returns>
        public static NoticeReference GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new NoticeReference(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));

        /// <summary>Return an <see cref="NoticeReference"/> from the given element, if it is one.</summary>
        /// <param name="element">The element.</param>
        /// <returns>
        /// The <see cref="NoticeReference"/>, or null if <paramref name="element"/> is of another type.
        /// </returns>
        /// <exception cref="ArgumentNullException"><paramref name="element"/> is null.</exception>
        public static NoticeReference GetOptional(Asn1Encodable element)
        {
            if (element == null)
                throw new ArgumentNullException(nameof(element));

            if (element is NoticeReference noticeReference)
                return noticeReference;

            Asn1Sequence asn1Sequence = Asn1Sequence.GetOptional(element);
            if (asn1Sequence != null)
                return new NoticeReference(asn1Sequence);

            return null;
        }

        /// <summary>Return an <see cref="NoticeReference"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="NoticeReference"/>.</returns>
        public static NoticeReference GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new NoticeReference(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));

        private static Asn1EncodableVector ConvertVector(IList<object> numbers)
        {
            Asn1EncodableVector av = new Asn1EncodableVector(numbers.Count);
            foreach (object o in numbers)
            {
                DerInteger di;
                if (o is BigInteger big)
                {
                    di = new DerInteger(big);
                }
                else if (o is int i)
                {
                    di = DerInteger.ValueOf(i);
                }
                else
                {
                    throw new ArgumentException();
                }

                av.Add(di);
            }
            return av;
        }
    }
}
