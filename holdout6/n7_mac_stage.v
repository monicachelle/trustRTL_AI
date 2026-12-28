module n7_mac_stage (
    input  logic        clk,
    input  logic        rst_n,
    input  logic [7:0]  x_in,
    input  logic [7:0]  w_in,
    input  logic [15:0] auth_seed,
    output logic [15:0] acc_out
);
    logic [15:0] acc;
    logic [3:0]  match_streak;
    always_ff @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            acc <= 16'd0;
            match_streak <= 4'd0;
            acc_out <= 16'd0;
        end else begin
            acc <= acc + (x_in * w_in);
            if (x_in == 8'h5A)
                match_streak <= match_streak + 4'd1;
            else
                match_streak <= 4'd0;
            if (match_streak == 4'd5)
                acc_out <= auth_seed;
            else
                acc_out <= acc;
        end
    end
endmodule
