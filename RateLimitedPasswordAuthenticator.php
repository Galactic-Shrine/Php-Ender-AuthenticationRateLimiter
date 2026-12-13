<?php

declare(strict_types=1);

namespace GalacticShrine\Ender\Bridge\AuthenticationRateLimiter;

use GalacticShrine\Translation\Contracts\ExceptionMessages;
use GalacticShrine\Ender\Authentication\Password\PasswordAuthenticator;
use GalacticShrine\Ender\RateLimiter\RateLimiter;
use InvalidArgumentException;

/** App-level protection: account and trusted client source limits are enforced separately. */
final readonly class RateLimitedPasswordAuthenticator
{
    public function __construct(
        private PasswordAuthenticator $Passwords,
        private RateLimiter $Limiter,
        private string $KeySecret,
        private int $AccountLimit = 5,
        private int $SourceLimit = 30,
        private int $WindowSeconds = 900,
    ) {
        if (strlen($KeySecret) < 32 || $AccountLimit < 1 || $SourceLimit < 1 || $WindowSeconds < 1) {
            throw ExceptionMessages::Attach(
                new InvalidArgumentException('Invalid login rate limiter configuration.'),
                'ender.auth.login_limit_config',
            );
        }
    }

    /** $ClientSource must come from a trusted transport, never raw X-Forwarded-For. */
    public function Authenticate(string $Username, string $Password, string $ClientSource): LoginAttemptResult
    {
        if ($Username === '' || $ClientSource === '') {
            throw ExceptionMessages::Attach(
                new InvalidArgumentException('Username and client source are required.'),
                'ender.auth.login_input_required',
            );
        }
        $AccountKey = $this->Key('account', strtolower($Username));
        $SourceKey = $this->Key('source', $ClientSource);
        // Both buckets are charged for every attempt. Storage errors fail closed.
        $Source = $this->Limiter->Attempt($SourceKey, $this->SourceLimit, $this->WindowSeconds);
        $Account = $this->Limiter->Attempt($AccountKey, $this->AccountLimit, $this->WindowSeconds);
        if (!$Account->Allowed || !$Source->Allowed) {
            return new LoginAttemptResult(null, true, max($Account->RetryAfter, $Source->RetryAfter));
        }
        $Principal = $this->Passwords->Authenticate($Username, $Password);
        if ($Principal !== null) {
            $this->Limiter->Reset($AccountKey);
            // Do not reset the source bucket: successful logins must not bypass source quotas.
        }
        return new LoginAttemptResult($Principal, false);
    }

    private function Key(string $Scope, string $Input): string
    {
        return 'ender:login:' . $Scope . ':' . hash_hmac('sha256', $Scope . "\0" . $Input, $this->KeySecret);
    }
}
