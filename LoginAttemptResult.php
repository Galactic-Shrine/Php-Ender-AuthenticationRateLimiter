<?php

declare(strict_types=1);

namespace GalacticShrine\Ender\Bridge\AuthenticationRateLimiter;

use GalacticShrine\Ender\Security\Principal;

final readonly class LoginAttemptResult
{
    public function __construct(
        public ?Principal $Principal,
        public bool $Throttled,
        public int $RetryAfter = 0,
    ) {}
}
