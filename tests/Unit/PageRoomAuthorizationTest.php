<?php

declare(strict_types=1);

namespace Grav\Plugin\Sync\Tests\Unit;

use Grav\Common\Config\Config;
use Grav\Common\Grav;
use Grav\Common\Page\Interfaces\PageInterface;
use Grav\Common\User\Interfaces\UserInterface;
use Grav\Framework\Acl\Permissions;
use Grav\Plugin\Api\PageAcl;
use Nyholm\Psr7\ServerRequest;
use Psr\Http\Message\ServerRequestInterface;
use Grav\Plugin\Sync\Http\AbstractSyncController;
use Grav\Plugin\Sync\Http\Exceptions\ForbiddenException;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use ReflectionProperty;

/**
 * Room endpoints must match AbstractApiController::authorizePageAction():
 * page denies beat global capabilities, page grants stand in for api.pages.*,
 * and neither may widen past api.access, API-key scopes or the demo lock.
 */
final class PageRoomAuthorizationTest extends TestCase
{
    private Grav $grav;

    public static function setUpBeforeClass(): void
    {
        // Optional integration: when GRAV_ROOT has grav-plugin-api installed,
        // make its PageAcl/PermissionResolver/DemoPolicy available without
        // adding a composer dependency to sync.
        $apiDir = rtrim((string) getenv('GRAV_ROOT'), '/') . '/user/plugins/api/classes/Api/';
        if (!\class_exists(PageAcl::class) && is_file($apiDir . 'PageAcl.php')) {
            spl_autoload_register(static function (string $class) use ($apiDir): void {
                $prefix = 'Grav\\Plugin\\Api\\';
                if (str_starts_with($class, $prefix)) {
                    $file = $apiDir . str_replace('\\', '/', substr($class, strlen($prefix))) . '.php';
                    if (is_file($file)) {
                        require_once $file;
                    }
                }
            });
        }
    }

    protected function setUp(): void
    {
        if (!\class_exists(PageAcl::class)) {
            $this->markTestSkipped('grav-plugin-api (PageAcl) is not available.');
        }

        Grav::resetInstance();
        $this->grav = new Grav([
            'config' => new Config([]),
            'permissions' => new Permissions(),
        ]);
        (new ReflectionProperty(Grav::class, 'instance'))->setValue(null, $this->grav);
    }

    protected function tearDown(): void
    {
        Grav::resetInstance();
    }

    #[Test]
    public function page_without_rules_falls_back_to_account_capabilities(): void
    {
        $page = $this->page(['title' => 'Plain']);
        $writer = $this->user(['access' => true, 'pages' => ['read' => true, 'write' => true]]);
        $reader = $this->user(['access' => true, 'pages' => ['read' => true, 'write' => false]]);

        $this->authorize($reader, $page, 'read', 'api.pages.read');
        $this->authorize($writer, $page, 'update', 'api.pages.write');

        $this->expectException(ForbiddenException::class);
        $this->authorize($reader, $page, 'update', 'api.pages.write');
    }

    #[Test]
    public function explicit_and_inherited_page_denies_beat_global_write(): void
    {
        $parent = $this->page(['permissions' => ['groups' => ['defaults' => '-ru']]]);
        $child = $this->page(['title' => 'Child'], $parent);
        $writer = $this->user(['access' => true, 'pages' => ['read' => true, 'write' => true]]);

        foreach ([$parent, $child] as $page) {
            foreach ([['read', 'api.pages.read'], ['update', 'api.pages.write']] as [$action, $perm]) {
                try {
                    $this->authorize($writer, $page, $action, $perm);
                    $this->fail("Expected page deny to refuse {$action}");
                } catch (ForbiddenException $e) {
                    $this->assertStringContainsString('Page permissions deny', $e->getMessage());
                }
            }
        }
    }

    #[Test]
    public function page_grant_stands_in_for_global_write(): void
    {
        $page = $this->page(['permissions' => ['groups' => ['defaults' => 'ru']]]);
        $reader = $this->user(['access' => true, 'pages' => ['read' => true, 'write' => false]]);

        $this->authorize($reader, $page, 'update', 'api.pages.write');
    }

    #[Test]
    public function page_grant_cannot_bypass_api_access_or_key_scopes(): void
    {
        $page = $this->page(['permissions' => ['groups' => ['defaults' => 'ru']]]);
        $noApi = $this->user(['access' => false, 'pages' => ['read' => true, 'write' => true]]);
        $scoped = $this->user(['access' => true, 'pages' => ['read' => true, 'write' => true]]);

        $this->assertRefused($noApi, $page, 'update', 'api.pages.write');
        $this->assertRefused($scoped, $page, 'update', 'api.pages.write', ['api.pages.read']);
        $this->authorize($scoped, $page, 'update', 'api.pages.write', ['api.pages']);
    }

    #[Test]
    public function only_super_within_scope_overrides_a_page_deny(): void
    {
        $page = $this->page(['permissions' => ['groups' => ['defaults' => '-ru']]]);
        $super = $this->user(['access' => true, 'super' => true]);

        $this->authorize($super, $page, 'update', 'api.pages.write');
        $this->assertRefused($super, $page, 'update', 'api.pages.write', ['api.pages.write']);
        $this->authorize($super, $page, 'update', 'api.pages.write', ['admin.super', 'api.pages.write']);
    }

    #[Test]
    public function group_super_counts_but_blanket_api_grant_is_not_super(): void
    {
        $this->grav['config'] = new Config([
            'groups' => ['admins' => ['enabled' => true, 'access' => ['api' => ['super' => true]]]],
        ]);
        $page = $this->page(['permissions' => ['groups' => ['defaults' => '-ru']]]);
        $groupSuper = $this->user([], ['admins']);
        $blanket = $this->user(true);

        $this->authorize($groupSuper, $page, 'update', 'api.pages.write');
        $this->assertRefused($blanket, $page, 'update', 'api.pages.write');
    }

    #[Test]
    public function demo_lock_blocks_writes_but_allows_reads(): void
    {
        $page = $this->page(['title' => 'Demo']);
        $demo = $this->user(['access' => true, 'super' => true, 'demo' => true]);

        $this->authorize($demo, $page, 'read', 'api.pages.read');
        $this->assertRefused($demo, $page, 'update', 'api.pages.write');
    }

    #[Test]
    public function falls_back_to_account_capability_without_permissions_service(): void
    {
        // Legacy Grav 1.7 container has no grav['permissions'] service.
        $this->grav['config'] = new Config([]);
        unset($this->grav['permissions']);

        $page = $this->page(['permissions' => ['groups' => ['defaults' => '-ru']]]);
        $writer = $this->user(['pages' => ['read' => true, 'write' => true]]);
        $reader = $this->user(['pages' => ['read' => true, 'write' => false]]);

        $this->authorize($writer, $page, 'update', 'api.pages.write');
        $this->assertRefused($reader, $page, 'update', 'api.pages.write');
    }

    private function assertRefused(
        UserInterface $user,
        PageInterface $page,
        string $action,
        string $permission,
        array $scopes = [],
    ): void {
        try {
            $this->authorize($user, $page, $action, $permission, $scopes);
            $this->fail("Expected {$permission} ({$action}) to be refused");
        } catch (\Grav\Plugin\Api\Exceptions\ApiException $e) {
            $this->assertSame(403, $e->getStatusCode());
        }
    }

    private function authorize(
        UserInterface $user,
        PageInterface $page,
        string $action,
        string $permission,
        array $scopes = [],
    ): void {
        $controller = new class ($this->grav, $this->grav['config']) extends AbstractSyncController {
            public function check(ServerRequestInterface $request, PageInterface $page, string $action, string $permission): void
            {
                $this->authorizePageAction($request, $page, $action, $permission);
            }
        };

        $request = (new ServerRequest('POST', '/api/v1/sync/pages/test/push'))
            ->withAttribute('api_user', $user);
        if ($scopes !== []) {
            $request = $request->withAttribute('api_key_scopes', $scopes);
        }

        $controller->check($request, $page, $action, $permission);
        $this->addToAssertionCount(1);
    }

    private function user(mixed $apiAccess, array $groups = []): UserInterface
    {
        $user = $this->createMock(UserInterface::class);
        $user->method('get')->willReturnCallback(
            static fn(string $key, mixed $default = null) => match ($key) {
                'username' => 'writer',
                'groups' => $groups,
                'access' => ['api' => $apiAccess],
                'access.api.demo' => \is_array($apiAccess) && ($apiAccess['demo'] ?? false),
                default => $default,
            },
        );

        return $user;
    }

    private function page(array $header, ?PageInterface $parent = null): PageInterface
    {
        $page = $this->createMock(PageInterface::class);
        $page->method('header')->willReturn(json_decode((string) json_encode($header)));
        $page->method('parent')->willReturn($parent);
        $page->method('path')->willReturn('/pages/' . spl_object_id($page));
        $page->method('language')->willReturn(null);

        return $page;
    }
}
