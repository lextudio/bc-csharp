namespace Org.BouncyCastle.Utilities.Net
{
    partial class IPAddress
    {

        private static bool IsParseableDecimal(string s, int pos, int end, int maxLength, bool allowLeadingZero,
            int minValue, int maxValue)
        {
            int length = end - pos;
            if (length < 1 | length > maxLength)
                return false;

            bool checkLeadingZero = length > 1 & !allowLeadingZero;
            if (checkLeadingZero && s[pos] == '0')
                return false;

            int value = 0;
            while (pos < end)
            {
                int d = GetDigitDecimal(s, pos++);
                if (d < 0)
                    return false;

                value *= 10;
                value += d;
            }

            return value >= minValue & value <= maxValue;
        }

        private static bool IsParseableHexadecimal(string s, int pos, int end, int maxLength, bool allowLeadingZero,
            int minValue, int maxValue)
        {
            int length = end - pos;
            if (length < 1 | length > maxLength)
                return false;

            bool checkLeadingZero = length > 1 & !allowLeadingZero;
            if (checkLeadingZero && s[pos] == '0')
                return false;

            int value = 0;
            while (pos < end)
            {
                int d = GetDigitHexadecimal(s, pos++);
                if (d < 0)
                    return false;

                value *= 16;
                value += d;
            }

            return value >= minValue & value <= maxValue;
        }

        private static int GetDigitDecimal(string s, int pos)
        {
            char c = s[pos];
            uint d = (uint)(c - '0');
            return d <= 9 ? (int)d : -1;
        }

        private static int GetDigitHexadecimal(string s, int pos)
        {
            char c = s[pos];
            uint d = (uint)c | 0x20U;
            d -= (d >= (uint)'a') ? ((uint)'a' - 10) : (uint)'0';
            return d <= 16 ? (int)d : -1;
        }
    }
}
