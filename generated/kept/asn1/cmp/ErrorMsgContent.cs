using System;

namespace Org.BouncyCastle.Asn1.Cmp
{
    partial class ErrorMsgContent
    {

        /// <summary>Return an <see cref="ErrorMsgContent"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="ErrorMsgContent"/>.</returns>
        public static ErrorMsgContent GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new ErrorMsgContent(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));

        /// <summary>Return an <see cref="ErrorMsgContent"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="ErrorMsgContent"/>.</returns>
        public static ErrorMsgContent GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new ErrorMsgContent(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
    }
}
