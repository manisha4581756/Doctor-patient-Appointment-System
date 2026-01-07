<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta http-equiv="X-UA-Compatible" content="IE=edge">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <link rel="stylesheet" href="css/animations.css">  
    <link rel="stylesheet" href="css/main.css">  
    <link rel="stylesheet" href="css/login.css">
        
    <title>Login</title>

    
    
</head>
<body>
    <?php
session_start();
date_default_timezone_set('Asia/Kolkata');

include("connection.php");

$error = '<label class="form-label">&nbsp;</label>';

if ($_SERVER["REQUEST_METHOD"] == "POST") {

    $email = trim($_POST['useremail']);
    $password = trim($_POST['userpassword']);

    // Prepared statement (SQL Injection safe)
    $stmt = $database->prepare("SELECT * FROM webuser WHERE email = ?");
    $stmt->bind_param("s", $email);
    $stmt->execute();
    $result = $stmt->get_result();

    if ($result->num_rows == 1) {

        $row = $result->fetch_assoc();
        $utype = $row['usertype'];

        if ($utype == 'p') {

            $stmt = $database->prepare("SELECT * FROM patient WHERE pemail = ?");
            $stmt->bind_param("s", $email);
            $stmt->execute();
            $check = $stmt->get_result();

            if ($check->num_rows == 1) {
                $data = $check->fetch_assoc();
                if (password_verify($password, $data['ppassword'])) {

                    $_SESSION['user'] = $email;
                    $_SESSION['usertype'] = 'p';
                    header("Location: patient/index.php");
                    exit;
                }
            }

        } elseif ($utype == 'a') {

            $stmt = $database->prepare("SELECT * FROM admin WHERE aemail = ?");
            $stmt->bind_param("s", $email);
            $stmt->execute();
            $check = $stmt->get_result();

            if ($check->num_rows == 1) {
                $data = $check->fetch_assoc();
                if (password_verify($password, $data['apassword'])) {

                    $_SESSION['user'] = $email;
                    $_SESSION['usertype'] = 'a';
                    header("Location: admin/index.php");
                    exit;
                }
            }

        } elseif ($utype == 'd') {

            $stmt = $database->prepare("SELECT * FROM doctor WHERE docemail = ?");
            $stmt->bind_param("s", $email);
            $stmt->execute();
            $check = $stmt->get_result();

            if ($check->num_rows == 1) {
                $data = $check->fetch_assoc();
                if (password_verify($password, $data['docpassword'])) {

                    $_SESSION['user'] = $email;
                    $_SESSION['usertype'] = 'd';
                    header("Location: doctor/index.php");
                    exit;
                }
            }
        }

        $error = '<label class="form-label" style="color:red;">Invalid email or password</label>';

    } else {
        $error = '<label class="form-label" style="color:red;">Account not found</label>';
    }
}
?>




    <center>
    <div class="container">
        <table border="0" style="margin: 0;padding: 0;width: 60%;">
            <tr>
                <td>
                    <p class="header-text">Welcome Back!</p>
                </td>
            </tr>
        <div class="form-body">
            <tr>
                <td>
                    <p class="sub-text">Login with your details to continue</p>
                </td>
            </tr>
            
                <form action="" method="POST" >
            <tr>
                <td class="label-td">
                    <label for="useremail" class="form-label">Email: </label>
                </td>
            </tr>
            <tr>
                <td class="label-td">
                    <input type="email" name="useremail" class="input-text" placeholder="Email Address" required>
                </td>
            </tr>
            <tr>
                <td class="label-td">
                    <label for="userpassword" class="form-label">Password: </label>
                </td>
            </tr>

            <tr>
                <td class="label-td">
                    <input type="Password" name="userpassword" class="input-text" placeholder="Password" required>
                </td>
            </tr>


            <tr>
                <td><br>
                <?php echo $error ?>
                </td>
            </tr>

            <tr>
                <td>
                    <input type="submit" value="Login" class="login-btn btn-primary btn">
                </td>
            </tr>
        </div>
            <tr>
                <td>
                    <br>
                    <label for="" class="sub-text" style="font-weight: 280;">Don't have an account&#63; </label>
                    <a href="signup.php" class="hover-link1 non-style-link">Sign Up</a>
                    <br><br><br>
                </td>
            </tr>
                        
                        
    
                        
                    
        </table>
        </form>

    </div>
</center>
</body>
</html>
